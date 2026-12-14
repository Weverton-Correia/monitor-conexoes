"""Monitor de conexões de rede.

Mostra quais programas estão escutando portas e com quem cada programa
está conversando, e aponta o que merece atenção numa investigação.

Exemplos:
    python monitor.py
    python monitor.py --permitidas 135,445
    python monitor.py --monitorar 5
"""

import argparse
import ipaddress
import os
import socket
import time

import psutil

# Programas do próprio Windows que atacantes costumam usar para se esconder
# (chamados de "LOLBins": living off the land binaries)
PROGRAMAS_SUSPEITOS_NA_REDE = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe",
    "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
}

# Portas muito usadas por ferramentas de ataque e acesso remoto
PORTAS_SUSPEITAS = {4444, 1337, 31337, 6667, 5555, 8888, 9001}

# Pastas de onde programas legítimos raramente rodam. São textos de busca,
# não caminhos usados pelo script (por isso o nosec no aviso do Bandit).
PASTAS_SUSPEITAS = ["\\temp\\", "\\downloads\\", "\\appdata\\local\\temp\\", "/tmp/"]  # nosec B108


def info_do_processo(pid):
    """Devolve (nome, caminho) do programa dono da conexão."""
    if not pid:
        return "?", ""
    try:
        processo = psutil.Process(pid)
        nome = processo.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "?", ""
    try:
        caminho = processo.exe()
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        caminho = ""
    return nome, caminho


def eh_externo(ip):
    """True se o IP for da internet (nem rede interna nem a própria máquina)."""
    endereco = ipaddress.ip_address(ip.split("%")[0])
    return endereco.is_global


def aceita_de_fora(conexao):
    """True se a porta escuta em todas as placas de rede ou num IP da rede."""
    ip = conexao.laddr.ip.split("%")[0]
    return not ipaddress.ip_address(ip).is_loopback


def motivos_de_alerta(conexao, nome, caminho, permitidas):
    """Devolve a lista de motivos para desconfiar da conexão (vazia = normal)."""
    motivos = []
    pasta = caminho.lower()
    for suspeita in PASTAS_SUSPEITAS:
        if suspeita in pasta:
            motivos.append("programa rodando de pasta temporária ou de downloads")
            break

    if conexao.status == psutil.CONN_LISTEN:
        porta = conexao.laddr.port
        # Só alerta portas que aceitam conexão de fora: as que escutam
        # apenas em 127.0.0.1 não são alcançáveis por outra máquina
        if permitidas and porta not in permitidas and aceita_de_fora(conexao):
            motivos.append("porta fora da linha de base")
        if porta in PORTAS_SUSPEITAS:
            motivos.append(f"porta {porta} é comum em ferramentas de ataque")
    elif conexao.raddr:
        if conexao.raddr.port in PORTAS_SUSPEITAS:
            motivos.append(
                f"conectado na porta {conexao.raddr.port}, comum em ferramentas de ataque"
            )
        if nome.lower() in PROGRAMAS_SUSPEITOS_NA_REDE and eh_externo(conexao.raddr.ip):
            motivos.append(f"{nome} conversando com a internet")
    return motivos


def coletar():
    """Lê as conexões TCP da máquina, separadas em escutando e estabelecidas."""
    escutando = []
    estabelecidas = []
    for conexao in psutil.net_connections(kind="tcp"):
        if conexao.status == psutil.CONN_LISTEN:
            escutando.append(conexao)
        elif conexao.status == psutil.CONN_ESTABLISHED and conexao.raddr:
            estabelecidas.append(conexao)
    return escutando, estabelecidas


def chave(conexao):
    """Identifica uma conexão para saber se ela é nova no modo monitorar."""
    destino = (conexao.raddr.ip, conexao.raddr.port) if conexao.raddr else None
    return (conexao.pid, conexao.laddr.ip, conexao.laddr.port, destino, conexao.status)


def linha_escutando(conexao, permitidas):
    nome, caminho = info_do_processo(conexao.pid)
    motivos = motivos_de_alerta(conexao, nome, caminho, permitidas)
    marca = "[ALERTA]" if motivos else "        "
    texto = f"{marca} {conexao.laddr.port:>5}/tcp  {nome} (PID {conexao.pid})"
    if aceita_de_fora(conexao):
        texto += "  aceita conexões de fora"
    return texto, motivos, caminho


def linha_estabelecida(conexao, permitidas):
    nome, caminho = info_do_processo(conexao.pid)
    motivos = motivos_de_alerta(conexao, nome, caminho, permitidas)
    marca = "[ALERTA]" if motivos else "        "
    destino = f"{conexao.raddr.ip}:{conexao.raddr.port}"
    onde = "internet" if eh_externo(conexao.raddr.ip) else "rede interna/local"
    texto = f"{marca} {nome} (PID {conexao.pid}) -> {destino}  [{onde}]"
    return texto, motivos, caminho


def imprimir(texto, motivos, caminho):
    print(texto)
    if motivos:
        if caminho:
            print(f"           caminho: {caminho}")
        for motivo in motivos:
            print(f"           motivo: {motivo}")


def relatorio(permitidas):
    """Mostra uma foto das conexões neste momento."""
    escutando, estabelecidas = coletar()

    print(f"=== Portas escutando ({len(escutando)}) ===")
    vistas = set()
    for conexao in sorted(escutando, key=lambda c: c.laddr.port):
        if (conexao.laddr.port, conexao.pid) in vistas:  # IPv4 e IPv6 repetidos
            continue
        vistas.add((conexao.laddr.port, conexao.pid))
        imprimir(*linha_escutando(conexao, permitidas))

    print(f"\n=== Conexões estabelecidas ({len(estabelecidas)}) ===")
    for conexao in sorted(estabelecidas, key=lambda c: info_do_processo(c.pid)[0].lower()):
        imprimir(*linha_estabelecida(conexao, permitidas))


def monitorar(intervalo, permitidas):
    """Fica olhando a máquina e mostra só as conexões NOVAS."""
    escutando, estabelecidas = coletar()
    conhecidas = {chave(c) for c in escutando + estabelecidas}
    print(f"Monitorando a cada {intervalo} s. {len(conhecidas)} conexões já existentes "
          "foram ignoradas. Ctrl+C para parar.\n")
    try:
        while True:
            time.sleep(intervalo)
            escutando, estabelecidas = coletar()
            agora = time.strftime("%H:%M:%S")
            for conexao in escutando + estabelecidas:
                if chave(conexao) in conhecidas:
                    continue
                conhecidas.add(chave(conexao))
                if conexao.status == psutil.CONN_LISTEN:
                    texto, motivos, caminho = linha_escutando(conexao, permitidas)
                    texto = "NOVA PORTA  " + texto
                else:
                    texto, motivos, caminho = linha_estabelecida(conexao, permitidas)
                    texto = "NOVA CONEXÃO " + texto
                imprimir(f"{agora} {texto}", motivos, caminho)
    except KeyboardInterrupt:
        print("\nMonitoramento encerrado.")


def ler_portas(texto):
    """Transforma "135,445" em {135, 445}."""
    return {int(parte) for parte in texto.split(",") if parte.strip()}


def main():
    parser = argparse.ArgumentParser(
        description="Mostra quais programas usam a rede e aponta o que é suspeito."
    )
    parser.add_argument("--permitidas", default="",
                        help='linha de base: portas que podem estar escutando, ex.: "135,445"')
    parser.add_argument("--monitorar", type=float, metavar="SEGUNDOS",
                        help="fica observando e mostra só as conexões novas")
    args = parser.parse_args()
    permitidas = ler_portas(args.permitidas)

    print(f"Máquina: {socket.gethostname()}")
    if os.name == "nt":
        print("Dica: rode o terminal como administrador para ver todos os programas.\n")

    if args.monitorar:
        monitorar(args.monitorar, permitidas)
    else:
        relatorio(permitidas)


if __name__ == "__main__":
    main()
