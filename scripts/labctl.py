#!/usr/bin/env python3
"""Run small, explicitly scoped authentication checks in a private lab."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Sequence, TextIO
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / ".env"
MAX_CANDIDATES_PER_LIST = 100
MAX_ATTEMPTS_PER_RUN = 200
RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


class LabError(Exception):
    """An actionable configuration or execution error."""


@dataclass(frozen=True)
class Settings:
    lab_network: ipaddress.IPv4Network
    target: ipaddress.IPv4Address
    ftp_port: int
    smb_port: int
    dvwa_url: str
    dvwa_host: ipaddress.IPv4Address
    dvwa_port: int
    dvwa_path: str
    dvwa_https: bool
    dvwa_username: str
    dvwa_session_id: str
    ftp_users: Path
    ftp_passwords: Path
    dvwa_passwords: Path
    smb_users: Path
    smb_spray_passwords: Path
    spray_delay: int


def load_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise LabError(f"Configuração não encontrada: {path}. Copie .env.example para .env e ajuste os valores.")

    values: dict[str, str] = {}
    for number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise LabError(f"Linha {number} inválida em {path}: esperado NOME=VALOR.")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise LabError(f"Nome de configuração inválido na linha {number}: {key!r}.")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def required(values: dict[str, str], key: str) -> str:
    value = values.get(key, "").strip()
    if not value:
        raise LabError(f"Configuração {key} ausente ou vazia.")
    return value


def private_network(raw: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise LabError(f"LAB_CIDR inválido: {raw!r}.") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise LabError("LAB_CIDR deve ser uma rede IPv4.")
    if network.prefixlen < 16 or not any(network.subnet_of(allowed) for allowed in RFC1918_NETWORKS):
        raise LabError("LAB_CIDR deve ser uma sub-rede privada RFC1918 com prefixo /16 ou mais específico.")
    return network


def lab_ipv4(raw: str, network: ipaddress.IPv4Network, label: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise LabError(f"{label} deve ser um endereço IPv4 literal; nomes DNS não são aceitos.") from exc
    if not isinstance(address, ipaddress.IPv4Address) or address not in network:
        raise LabError(f"{label} precisa estar dentro de LAB_CIDR ({network}).")
    if address in (network.network_address, network.broadcast_address):
        raise LabError(f"{label} não pode ser o endereço de rede ou broadcast.")
    return address


def port_value(values: dict[str, str], key: str, default: int) -> int:
    raw = values.get(key, str(default)).strip()
    try:
        result = int(raw)
    except ValueError as exc:
        raise LabError(f"{key} precisa ser um número entre 1 e 65535.") from exc
    if not 1 <= result <= 65535:
        raise LabError(f"{key} precisa ser um número entre 1 e 65535.")
    return result


def configured_path(values: dict[str, str], key: str) -> Path:
    raw = required(values, key)
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = ROOT / path
    return path.resolve()


def parse_settings(values: dict[str, str]) -> Settings:
    network = private_network(required(values, "LAB_CIDR"))
    target = lab_ipv4(required(values, "TARGET_HOST"), network, "TARGET_HOST")

    raw_dvwa_url = required(values, "DVWA_BASE_URL")
    try:
        parsed = urlsplit(raw_dvwa_url)
    except ValueError as exc:
        raise LabError("DVWA_BASE_URL não é uma URL válida.") from exc
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise LabError("DVWA_BASE_URL precisa ser uma URL HTTP(S), por exemplo http://192.168.56.102/dvwa.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise LabError("DVWA_BASE_URL não pode incluir credenciais, query string ou fragmento.")
    try:
        dvwa_host_raw = parsed.hostname or ""
        dvwa_host = lab_ipv4(dvwa_host_raw, network, "DVWA_BASE_URL host")
        dvwa_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise LabError("Porta inválida em DVWA_BASE_URL.") from exc
    if not 1 <= dvwa_port <= 65535:
        raise LabError("A porta em DVWA_BASE_URL precisa estar entre 1 e 65535.")
    dvwa_path = parsed.path.rstrip("/")
    if ".." in dvwa_path.split("/"):
        raise LabError("DVWA_BASE_URL não pode conter segmentos '..'.")
    if not dvwa_path:
        dvwa_path = ""

    session_id = values.get("DVWA_PHPSESSID", "").strip()
    if session_id and session_id != "REPLACE_WITH_YOUR_SESSION_ID" and not re.fullmatch(r"[A-Za-z0-9,-]{1,128}", session_id):
        raise LabError("DVWA_PHPSESSID contém caracteres inválidos; confira o valor sem aspas ou espaços.")

    username = values.get("DVWA_USERNAME", "admin").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", username):
        raise LabError("DVWA_USERNAME deve ter 1–64 caracteres alfanuméricos ou . _ @ -.")

    delay_raw = values.get("SPRAY_DELAY_SECONDS", "2").strip()
    try:
        delay = int(delay_raw)
    except ValueError as exc:
        raise LabError("SPRAY_DELAY_SECONDS precisa ser um inteiro entre 1 e 30.") from exc
    if not 1 <= delay <= 30:
        raise LabError("SPRAY_DELAY_SECONDS precisa ser um inteiro entre 1 e 30.")

    return Settings(
        lab_network=network,
        target=target,
        ftp_port=port_value(values, "FTP_PORT", 21),
        smb_port=port_value(values, "SMB_PORT", 445),
        dvwa_url=raw_dvwa_url,
        dvwa_host=dvwa_host,
        dvwa_port=dvwa_port,
        dvwa_path=dvwa_path,
        dvwa_https=parsed.scheme == "https",
        dvwa_username=username,
        dvwa_session_id=session_id,
        ftp_users=configured_path(values, "FTP_USERS"),
        ftp_passwords=configured_path(values, "FTP_PASSWORDS"),
        dvwa_passwords=configured_path(values, "DVWA_PASSWORDS"),
        smb_users=configured_path(values, "SMB_USERS"),
        smb_spray_passwords=configured_path(values, "SMB_SPRAY_PASSWORDS"),
        spray_delay=delay,
    )


def read_wordlist(path: Path, label: str) -> list[str]:
    if not path.is_file():
        raise LabError(f"{label} não encontrado: {path}")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise LabError(f"{label} precisa ser texto UTF-8: {path}") from exc
    items: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        if any(ch in item for ch in "\r\n\x00"):
            raise LabError(f"Entrada inválida em {label}: {path}")
        if item not in seen:
            seen.add(item)
            items.append(item)
    if not items:
        raise LabError(f"{label} está vazio: {path}")
    if len(items) > MAX_CANDIDATES_PER_LIST:
        raise LabError(f"{label} tem {len(items)} entradas; o limite do laboratório é {MAX_CANDIDATES_PER_LIST}.")
    return items


def require_attempt_budget(users: int, passwords: int, label: str) -> None:
    attempts = users * passwords
    if attempts > MAX_ATTEMPTS_PER_RUN:
        raise LabError(
            f"{label} faria {attempts} tentativas; o limite deste projeto é {MAX_ATTEMPTS_PER_RUN}. "
            "Reduza as wordlists para manter o exercício curto e controlado."
        )


@contextmanager
def temporary_wordlist(items: Sequence[str]) -> Iterator[Path]:
    fd, raw_path = tempfile.mkstemp(prefix="medusa-lab-", suffix=".txt")
    path = Path(raw_path)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(items) + "\n")
        yield path
    finally:
        path.unlink(missing_ok=True)


def artifacts_dir() -> Path:
    path = ROOT / "artifacts"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"O caminho de artefatos precisa ser um diretório real: {path}")
    path.chmod(0o700)
    return path


def artifact_path(label: str, suffix: str = ".log") -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    return artifacts_dir() / f"{timestamp}_{label}{suffix}"


def open_private_artifact(path: Path) -> TextIO:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def printable_command(args: Sequence[str], secrets: Sequence[str] = ()) -> str:
    visible = list(args)
    for index, arg in enumerate(visible):
        for secret in secrets:
            if secret:
                arg = arg.replace(secret, "<redacted>")
        visible[index] = arg
    return shlex.join(visible)


def run_streamed(args: Sequence[str], label: str, secrets: Sequence[str] = ()) -> int:
    log_path = artifact_path(label)
    display = "$ " + printable_command(args, secrets)
    print(display)
    print(f"Saída será salva em: {log_path.relative_to(ROOT)}")
    with open_private_artifact(log_path) as log:
        log.write(display + "\n\n")
        process = subprocess.Popen(
            list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        try:
            assert process.stdout is not None
            for line in process.stdout:
                sys.stdout.write(line)
                log.write(line)
            return_code = process.wait()
        except KeyboardInterrupt:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
            raise
    return return_code


def require_binary(name: str) -> str:
    executable = shutil.which(name)
    if not executable:
        raise LabError(f"Ferramenta não encontrada no PATH: {name}")
    return executable


def command_check(settings: Settings) -> int:
    print(f"Rede privada permitida: {settings.lab_network}")
    print(f"Alvo de serviços: {settings.target}")
    print(f"Alvo DVWA: {settings.dvwa_host}:{settings.dvwa_port}{settings.dvwa_path}")
    errors = 0
    medusa = shutil.which("medusa")
    enum_tool = shutil.which("enum4linux-ng")
    for name, location in (("medusa", medusa), ("enum4linux-ng", enum_tool)):
        print(f"{'OK' if location else 'AUSENTE'} ferramenta {name}" + (f": {location}" if location else ""))
        errors += int(location is None)
    if medusa:
        try:
            result = subprocess.run(
                [medusa, "-d"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            module_output = result.stdout + result.stderr
            available = {
                name.lower()
                for name in re.findall(r"\+\s+([A-Za-z0-9-]+)\.mod\b", module_output, flags=re.IGNORECASE)
            }
            for module in ("ftp", "web-form", "smbnt"):
                ok = module in available
                print(f"{'OK' if ok else 'AUSENTE'} módulo Medusa {module}")
                errors += int(not ok)
            if result.returncode != 0:
                print(f"ERRO medusa -d retornou código {result.returncode}")
                errors += 1
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"ERRO não foi possível consultar módulos Medusa: {exc}")
            errors += 1
    for label, path in (
        ("FTP usuários", settings.ftp_users),
        ("FTP senhas", settings.ftp_passwords),
        ("DVWA senhas", settings.dvwa_passwords),
        ("SMB usuários", settings.smb_users),
        ("SMB senhas para spray", settings.smb_spray_passwords),
    ):
        try:
            entries = read_wordlist(path, label)
            print(f"OK {label}: {len(entries)} entradas")
        except LabError as exc:
            print(f"ERRO {exc}")
            errors += 1
    try:
        require_attempt_budget(
            len(read_wordlist(settings.ftp_users, "FTP_USERS")),
            len(read_wordlist(settings.ftp_passwords, "FTP_PASSWORDS")),
            "FTP",
        )
        require_attempt_budget(1, len(read_wordlist(settings.dvwa_passwords, "DVWA_PASSWORDS")), "DVWA")
        require_attempt_budget(
            len(read_wordlist(settings.smb_users, "SMB_USERS")),
            len(read_wordlist(settings.smb_spray_passwords, "SMB_SPRAY_PASSWORDS")),
            "SMB password spraying",
        )
    except LabError as exc:
        print(f"ERRO {exc}")
        errors += 1
    if settings.dvwa_session_id == "REPLACE_WITH_YOUR_SESSION_ID" or not settings.dvwa_session_id:
        print("PENDENTE sessão DVWA: configure DVWA_PHPSESSID em .env para o cenário web.")
        errors += 1
    print("Nenhum pacote foi enviado ao alvo por este comando.")
    return 1 if errors else 0


def command_ftp(settings: Settings, medusa: str) -> int:
    users = read_wordlist(settings.ftp_users, "FTP_USERS")
    passwords = read_wordlist(settings.ftp_passwords, "FTP_PASSWORDS")
    require_attempt_budget(len(users), len(passwords), "FTP")
    with temporary_wordlist(users) as user_file, temporary_wordlist(passwords) as password_file:
        args = [
            medusa,
            "-h", str(settings.target),
            "-n", str(settings.ftp_port),
            "-M", "ftp",
            "-U", str(user_file),
            "-P", str(password_file),
            "-T", "1",
            "-t", "1",
            "-v", "4",
        ]
        return run_streamed(args, "ftp-medusa")


def command_dvwa(settings: Settings, medusa: str) -> int:
    if settings.dvwa_session_id == "REPLACE_WITH_YOUR_SESSION_ID" or not settings.dvwa_session_id:
        raise LabError("Configure DVWA_PHPSESSID em .env usando sua sessão autenticada do DVWA.")
    passwords = read_wordlist(settings.dvwa_passwords, "DVWA_PASSWORDS")
    require_attempt_budget(1, len(passwords), "DVWA")
    form_path = f"{settings.dvwa_path}/vulnerabilities/brute/" or "/vulnerabilities/brute/"
    cookie = f"Cookie: security=low; PHPSESSID={settings.dvwa_session_id}"
    with temporary_wordlist(passwords) as password_file:
        args = [
            medusa,
            "-h", str(settings.dvwa_host),
            "-n", str(settings.dvwa_port),
            *(["-s"] if settings.dvwa_https else []),
            "-u", settings.dvwa_username,
            "-P", str(password_file),
            "-M", "web-form",
            "-m", f"FORM:{form_path}",
            "-m", "FORM-DATA:GET?username=&password=&Login=Login",
            "-m", "DENY-SIGNAL:Username and/or password incorrect.",
            "-m", f"CUSTOM-HEADER:{cookie}",
            "-T", "1",
            "-t", "1",
            "-v", "4",
        ]
        return run_streamed(args, "dvwa-medusa", secrets=(settings.dvwa_session_id,))


def command_smb_enum(settings: Settings) -> int:
    enum_tool = require_binary("enum4linux-ng")
    output_base = artifact_path("smb-enumeration", suffix="")
    args = [enum_tool, "-U", "-oA", str(output_base), str(settings.target)]
    return run_streamed(args, "smb-enum")


def command_smb_spray(settings: Settings, medusa: str) -> int:
    users = read_wordlist(settings.smb_users, "SMB_USERS")
    passwords = read_wordlist(settings.smb_spray_passwords, "SMB_SPRAY_PASSWORDS")
    require_attempt_budget(len(users), len(passwords), "SMB password spraying")
    user_file_ctx = temporary_wordlist(users)
    overall_status = 0
    try:
        with user_file_ctx as user_file:
            for index, password in enumerate(passwords):
                print(f"Rodada {index + 1}/{len(passwords)}: uma senha para {len(users)} usuário(s).")
                with temporary_wordlist([password]) as password_file:
                    args = [
                        medusa,
                        "-h", str(settings.target),
                        "-n", str(settings.smb_port),
                        "-M", "smbnt",
                        "-U", str(user_file),
                        "-P", str(password_file),
                        "-T", "1",
                        "-t", "1",
                        "-v", "4",
                    ]
                    status = run_streamed(args, f"smb-spray-round-{index + 1:02d}")
                    overall_status = overall_status or status
                if index + 1 < len(passwords):
                    print(f"Aguardando {settings.spray_delay}s antes da próxima rodada de spray.")
                    time.sleep(settings.spray_delay)
    except KeyboardInterrupt:
        print("Interrompido pelo operador; rodadas restantes canceladas.", file=sys.stderr)
        return 130
    return overall_status


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auditoria de autenticação com Medusa em uma única rede IPv4 privada de laboratório."
    )
    parser.add_argument("command", choices=("check", "ftp", "dvwa", "smb-enum", "smb-spray"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="arquivo .env (padrão: .env na raiz)")
    parser.add_argument(
        "--confirm-lab",
        action="store_true",
        help="confirma que o alvo está isolado e autorizado; obrigatório para operações de rede",
    )
    args = parser.parse_args(argv)

    try:
        settings = parse_settings(load_env_file(args.config.resolve()))
        if args.command == "check":
            return command_check(settings)
        if not args.confirm_lab:
            raise LabError("Operações de rede exigem --confirm-lab após confirmar o escopo isolado.")
        if args.command == "smb-enum":
            return command_smb_enum(settings)
        medusa = require_binary("medusa")
        if args.command == "ftp":
            return command_ftp(settings, medusa)
        if args.command == "dvwa":
            return command_dvwa(settings, medusa)
        if args.command == "smb-spray":
            return command_smb_spray(settings, medusa)
        raise LabError(f"Comando não implementado: {args.command}")
    except LabError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"ERRO: executável não encontrado: {exc.filename}", file=sys.stderr)
        return 127
    except KeyboardInterrupt:
        print("Interrompido pelo operador.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
