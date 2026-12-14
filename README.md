# Monitor de conexões

[![CI](https://github.com/Weverton-Correia/monitor-conexoes/actions/workflows/ci.yml/badge.svg)](https://github.com/Weverton-Correia/monitor-conexoes/actions/workflows/ci.yml)

Script em Python que mostra, de dentro da máquina, **quais programas estão escutando portas** e **com quem cada programa está conversando**, e aponta o que merece atenção numa investigação.

Completa o [verificador-portas](https://github.com/Weverton-Correia/verificador-portas): o verificador olha de fora e diz "a porta 4444 está aberta"; o monitor olha de dentro e diz "quem abriu foi o programa X, que está na pasta Downloads".

## O que ele faz

- Lista as portas TCP em escuta com o programa dono, o PID e se a porta aceita conexões de outras máquinas.
- Lista as conexões estabelecidas, dizendo se o destino está na internet ou na rede interna.
- Aponta como **[ALERTA]**, com o motivo:
  - programa rodando de pasta temporária ou de downloads, onde programas legítimos raramente ficam;
  - porta em escuta, alcançável pela rede, fora da linha de base (`--permitidas`);
  - porta comum em ferramentas de ataque e acesso remoto (4444, 1337, 31337, 6667…);
  - programas do próprio Windows muito usados por atacantes (`powershell.exe`, `cmd.exe`, `rundll32.exe`, `mshta.exe`, `certutil.exe`…) conversando com a internet.
- No modo `--monitorar`, fica observando e mostra só as portas e conexões **novas**, com o horário.

## Como usar

Requer Python 3 e a biblioteca `psutil`:

```
pip install -r requirements.txt
python monitor.py                         # foto das conexões agora
python monitor.py --permitidas 135,445    # com linha de base
python monitor.py --monitorar 5           # olha a cada 5 segundos, Ctrl+C para parar
```

No Windows, rode o terminal **como administrador** para ver o nome de todos os programas. Sem isso, os processos do sistema aparecem como `?`.

Exemplo de saída (máquina de teste, com um programa escutando na porta 4444):

```
=== Portas escutando (31) ===
           135/tcp  svchost.exe (PID 1644)  aceita conexões de fora
           445/tcp  System (PID 4)  aceita conexões de fora
[ALERTA]  3389/tcp  svchost.exe (PID 4524)  aceita conexões de fora
           caminho: C:\Windows\System32\svchost.exe
           motivo: porta fora da linha de base
[ALERTA]  4444/tcp  update.exe (PID 7312)  aceita conexões de fora
           caminho: C:\Users\usuario\Downloads\update.exe
           motivo: programa rodando de pasta temporária ou de downloads
           motivo: porta 4444 é comum em ferramentas de ataque

=== Conexões estabelecidas (24) ===
[ALERTA] powershell.exe (PID 8120) -> 203.0.113.50:443  [internet]
           caminho: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
           motivo: powershell.exe conversando com a internet
```

Modo monitorar:

```
Monitorando a cada 1.0 s. 68 conexões já existentes foram ignoradas. Ctrl+C para parar.
08:30:41 NOVA PORTA  [ALERTA] 31337/tcp  python.exe (PID 35364)  aceita conexões de fora
           motivo: porta 31337 é comum em ferramentas de ataque
```

## Como ler um alerta

Um alerta não é prova de ataque: é algo para olhar com atenção. O PowerShell conversando com a internet pode ser uma atualização legítima, e a porta 3389 aberta pode ser o acesso remoto que a equipe usa. O passo seguinte é confirmar: quem instalou o programa, desde quando ele roda, se a assinatura digital é válida e se o IP de destino é conhecido.

## Limitações e próximos passos

- Olha só TCP.
- O modo monitorar compara fotos tiradas a cada intervalo: uma conexão que abre e fecha entre duas fotos não aparece. Ferramentas como o Sysmon registram cada conexão no momento em que ela acontece.
- As listas de portas e programas suspeitos são pequenas e fixas no código. Próximo passo: lê-las de um arquivo de configuração e consultar a reputação dos IPs de destino.
- Não verifica a assinatura digital dos programas.
