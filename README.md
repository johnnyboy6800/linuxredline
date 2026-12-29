# LinuxRedline

**Linux Digital Forensics & Incident Response**

LinuxRedline é uma plataforma desktop para investigação de incidentes e análise forense em Linux. A interface foi construída com PySide6, com foco em coleta orientada a evidências, integridade de arquivos, detecção de persistência, análise de processos e rede, correlação em um centro de investigação e geração de relatórios em português.

O projeto é inspirado no fluxo de investigação do Mandiant Redline, mas é específico para ambientes Linux. A abordagem é defensiva: os achados são **pistas para validação**, não vereditos automáticos de malware.

> Use a ferramenta apenas em sistemas e investigações para os quais você tem autorização explícita.

---

## Recursos principais

- **Dashboard**: host, distribuição, kernel, usuário, uptime, CPU, memória, disco, processos, conexões, alertas e tendências coletadas.
- **Monitor ao vivo**: início/fim de processos, uso de CPU/memória, conexões de rede, alterações em diretórios e pistas heurísticas, com controle de intervalo, filtro e exportação CSV.
- **Explorer de processos**: inventário de processos e detalhes com metadados, PID/PPID, usuário, linha de comando, hash SHA-256 do executável, conexões, arquivos abertos, hierarquia e indicadores heurísticos.
- **Análise de rede**: conexões ativas, processo associado, IPs/portas/local/remoto, estado, IPs de interface e consulta opcional a inteligência de ameaças para IP.
- **Análise de persistência**: unidades systemd (serviços, timers e sockets), cron, inicialização de shell, SSH `authorized_keys` e autostart de desktop, com localização, permissões, metadados e indicadores.
- **Integridade de arquivos**: criação de baseline com SHA-256, verificação e detecção de arquivos modificados, adicionados, removidos e alterações de metadados.
- **Scanner YARA**: compilação de regras, varredura de arquivos e, opcionalmente, executáveis de processos, com inspeção de matches e registro de alertas.
- **Centro de investigação**: casos, notas, alertas atribuídos, contexto e árvore de investigação.
- **Coleta de evidências**: snapshot somente leitura de sistema, processos, rede, persistência e achados, com ID único por coleta, analista responsável, timestamps UTC, manifesto SHA-256 assinado em Ed25519, histórico persistente de verificações e exportação em ZIP com o pacote completo.
- **Relatórios**: geração de HTML em português a partir de dados reais, notas, alertas, métricas e estado do host.
- **Configurações**: intervalos, diretórios, caminhos de integridade, regras/paths YARA, limite de tamanho, chaves de API opcionais, autorização de consultas externas e caminhos de dados.

A interface tem tema escuro inspirado em plataformas de SOC, com fonte monospaced para informações técnicas. O texto principal está em português; alguns títulos de página mantêm nomes técnicos em inglês.

---

## Requisitos

- Linux, com foco em Ubuntu. Outras distribuições podem funcionar dependendo dos caminhos e interfaces disponíveis.
- Python 3.12 ou superior.
- PySide6 6.6 ou superior.
- psutil 5.9 ou superior.
- yara-python 4.3 ou superior.
- Jinja2 3.1 ou superior.
- cryptography 42 ou superior (assinatura/verificação Ed25519 dos manifestos).
- Um ambiente gráfico (X11/Wayland) para usar a interface.
- Para varreduras de arquivos do sistema, permissões de leitura podem ser necessárias. A aplicação não exige root para iniciar, mas alguns dados só serão acessíveis com privilégios elevados.

Dependências declaradas em `pyproject.toml`:

```text
PySide6>=6.6
psutil>=5.9
yara-python>=4.3
Jinja2>=3.1
cryptography>=42
```

O extra de testes declara `pytest>=8.0`.

---

## Instalação

A partir da raiz do projeto:

```bash
cd /caminho/para/linuxredline
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

Para usar o comando `linuxredline`:

```bash
linuxredline
```

Também é possível executar como módulo:

```bash
python -m linuxredline
```

Instalação sem edição:

```bash
python -m pip install .
```

Para ambiente de desenvolvimento com o extra de testes:

```bash
python -m pip install -e ".[test]"
```

O pacote inclui o template HTML de relatório e a regra YARA de exemplo em `linuxredline/templates` e `linuxredline/rules`.

### Instalação por distribuição

Todos os métodos exigem Python 3.12+ e criam um ambiente virtual; o aplicativo não precisa ser instalado com `sudo`. As dependências do sistema são apenas as bibliotecas nativas usadas pelo Qt/OpenGL e pelo carregamento do plugin `xcb`.

#### Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y python3.12 python3.12-venv python3-pip \
  libgl1 libegl1 libxkbcommon-x11-0 libxcb-cursor0 libfontconfig1

cd /caminho/para/linuxredline
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

Se o pacote `python3.12` não existir no repositório padrão (comum no Debian 12/Ubuntu 22.04), instale um Python 3.12+ por um método mantido para a sua distro (por exemplo, `deadsnakes` no Ubuntu ou `uv`) e use esse interpretador para criar o venv. O LinuxRedline exige `requires-python = ">=3.12"`; rodar com 3.11 não é suportado.

#### Fedora

```bash
sudo dnf install -y python3.12 python3.12-pip \
  mesa-libGL libglvnd-glx libxkbcommon-x11 xcb-util-cursor

cd /caminho/para/linuxredline
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

Ajuste os nomes dos pacotes se a sua versão do Fedora diferir; `mesa-libGL` fornece `libGL.so.1` e `xcb-util-cursor` fornece `libxcb-cursor.so.0`.

#### Arch / Manjaro

```bash
sudo pacman -S --needed python python-pip \
  mesa libxkbcommon-x11 xcb-util-cursor

cd /caminho/para/linuxredline
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

#### Verificação rápida

```bash
linuxredline --version
linuxredline
```

Se a janela não abrir e o terminal mostrar um erro do plugin `xcb`, veja a seção [Solução de problemas](#solução-de-problemas-erro-do-qt-xcb-e-libxcb-cursor0). Em servidor sem sessão gráfica, a interface não abre; use uma máquina com desktop ou acesso remoto com gráfico.

> A versão 1.2.0 Beta distribui o aplicativo por `pip`. Pacotes `.deb`/AppImage e a matriz de empacotamento fazem parte da fase de release e ainda não estão publicados; não espere por eles nesta versão.

---

## Executando

```bash
linuxredline
```

Opções da linha de comando:

```text
--config Caminho alternativo para config.json
--db      Caminho alternativo para o banco SQLite (usado nesta execução)
--version Mostra a versão
--help    Mostra a ajuda
```

Exemplos:

```bash
linuxredline --version
linuxredline --config ~/.config/linuxredline/config.json --db ~/ir/case.sqlite3
linuxredline verify-evidence ~/ir/evidence/caso-1-20261226-120000-1a2b3c4d
linuxredline export-evidence ~/ir/evidence/caso-1-20261226-120000-1a2b3c4d -o ~/ir/evidencias.zip
```

`verify-evidence` recalcula hashes, confere a assinatura Ed25519 e registra a tentativa no histórico de verificações do banco (saindo com código 1 quando o pacote não está íntegro). `export-evidence` cria um ZIP contendo os artefatos, o manifesto e a assinatura, o histórico de verificações e um `export_manifest.json`/`SHA256SUMS.txt` com o hash de cada arquivo do pacote exportado. As opções globais (`--config`, `--db`) devem vir antes do subcomando.

O `--db` altera o banco para a sessão atual. Para tornar a escolha permanente, configure o caminho em **Configurações** ou edite o `config.json`.

---

## Primeira execução e caminhos de dados

Por padrão, a aplicação usa o padrão XDG em `$XDG_DATA_HOME/linuxredline`, ou `~/.local/share/linuxredline` quando `XDG_DATA_HOME` não está definido.

| Item | Caminho padrão |
|---|---|
| Configuração | `$XDG_DATA_HOME/linuxredline/config.json` |
| Banco SQLite | `$XDG_DATA_HOME/linuxredline/linuxredline.db` |
| Evidências | `$XDG_DATA_HOME/linuxredline/evidence` |
| Relatórios | `$XDG_DATA_HOME/linuxredline/reports` |
| Chave de assinatura Ed25519 | `$XDG_DATA_HOME/linuxredline/keys/manifest-signing.pem` |

O arquivo de configuração é gravado com permissão `0600`. Os diretórios de dados e evidências são criados com `0700`. O banco usa SQLite em modo WAL.

A configuração contém, entre outros:

- intervalos de atualização do dashboard, processos e monitor;
- diretórios monitorados;
- caminhos e exclusões da integridade de arquivos;
- limite máximo por arquivo na integridade;
- diretório de regras YARA e caminhos de varredura;
- limite máximo por arquivo no YARA;
- opção de varrer executáveis de processos;
- opção de consultas externas de inteligência de ameaças;
- chaves opcionais da VirusTotal e AbuseIPDB;
- analista responsável padrão e caminho da chave Ed25519 dos manifestos;
- caminhos do banco, evidências e relatórios.

Os caminhos padrão de varredura são apenas exemplos práticos e podem ser ajustados em **Configurações**. Varrer `/` completo é lento e pode gerar muitos erros de permissão; prefira caminhos alvo, exclusões e limites adequados ao caso.

### Observações sobre configuração

- A configuração é salva ao pressionar salvar em **Configurações**.
- Chaves de API ficam locais e não precisam ser compartilhadas.
- As chaves de API e a autorização de consultas externas são desabilitadas por padrão.
- `yara_timeout_seconds` vale para cada arquivo varrido; não há limite de tempo para a varredura inteira.
- Evite colar segredos em notas ou alertas: relatórios e evidências incluem conteúdo de investigação inserido pelo analista.

---

## Referência de configuração

A configuração é um JSON em `$XDG_DATA_HOME/linuxredline/config.json` (ou `~/.local/share/linuxredline/config.json`), gravado com permissão `0600` porque pode conter chaves de API. O aplicativo carrega o arquivo e o mescla com os padrões: uma chave ausente ou com tipo incompatível volta ao padrão. As alterações feitas na janela **Configurações** (ou na edição manual) são gravadas com todas as chaves atuais. As opções `--config` e `--db` da linha de comando valem apenas para a execução atual e não são persistidas.

| Chave | Padrão | Tipo | Para que serve |
|---|---|---|---|
| `dashboard_refresh_ms` | `5000` | inteiro (ms) | Intervalo da atualização automática do dashboard. |
| `process_refresh_ms` | `2000` | inteiro (ms) | Intervalo do Explorer de processos. |
| `monitor_interval_ms` | `2000` | inteiro (ms) | Intervalo do motor de monitoramento ao vivo. |
| `monitor_dirs` | `["/tmp", "/var/tmp"]` | lista de caminhos | Pastas observadas por criação, remoção e alteração de arquivos. |
| `integrity_paths` | `["/etc", "/usr/local/bin", "/usr/local/sbin"]` | lista de caminhos | Caminhos incluídos no baseline e na verificação de integridade. |
| `integrity_exclusions` | `["/etc/ssl/private", "/etc/mtab", "/proc", "/sys", "/dev"]` | lista de caminhos | Caminhos ignorados pela integridade. |
| `integrity_max_file_size` | `52428800` (50 MiB) | inteiro (bytes) | Limite de tamanho por arquivo na integridade; acima dele a análise é pulada para controlar o custo. |
| `yara_rules_dir` | `<instalação>/linuxredline/rules` | caminho | Diretório com as regras YARA compiladas na varredura. |
| `yara_paths` | `["/tmp", "/var/tmp"]` | lista de caminhos | Alvos da varredura YARA. |
| `yara_max_file_size` | `67108864` (64 MiB) | inteiro (bytes) | Limite de tamanho por arquivo no YARA; arquivos maiores não são analisados. |
| `yara_timeout_seconds` | `30` | inteiro (segundos) | Tempo máximo por arquivo varrido; não é o tempo total da varredura. |
| `scan_process_executables` | `false` | booleano | Inclui os executáveis de processos em execução como alvo da varredura YARA. |
| `virustotal_api_key` | `""` | string | Chave da VirusTotal; só é usada com `allow_external_lookup` verdadeiro. |
| `abuseipdb_api_key` | `""` | string | Chave da AbuseIPDB; condição igual. |
| `allow_external_lookup` | `false` | booleano | Autoriza consultas externas de inteligência de ameaças. As consultas só aceitam IP e exigem confirmação na interface. |
| `db_path` | `$XDG_DATA_HOME/linuxredline/linuxredline.db` | caminho | Banco SQLite (WAL). |
| `evidence_dir` | `$XDG_DATA_HOME/linuxredline/evidence` | caminho | Pasta onde as coletas assinadas são gravadas. |
| `report_dir` | `$XDG_DATA_HOME/linuxredline/reports` | caminho | Pasta dos relatórios HTML. |
| `analyst` | `""` | string | Analista responsável por coletas/verificações. Vazio faz os comandos usarem o usuário do sistema. |
| `language` | `"en"` | string | Idioma da interface: `en` (English, padrão) ou `pt-BR` (Português). A troca pode ser feita em Configurações e vale imediatamente. |
| `signing_key_path` | `$XDG_DATA_HOME/linuxredline/keys/manifest-signing.pem` | caminho | Chave privada Ed25519 dos manifestos (`0600`). |
| `investigation_dir` | `$XDG_DATA_HOME/linuxredline/investigations` | caminho | Diretório de trabalho das investigações, criado com `0700`. |
| `onboarding_completed` | `false` | booleano | Controla a exibição do tutorial de primeiro uso. |
| `notification_preferences` | ver abaixo | objeto | Categorias de notificação habilitadas e janela de deduplicação. |

`notification_preferences`:

```json
{
  "process": true,
  "file": true,
  "network": true,
  "persistence": true,
  "yara": true,
  "dedupe_seconds": 300
}
```

As chaves `process`, `file`, `network`, `persistence` e `yara` ligam/desligam cada categoria; `dedupe_seconds` é a janela em que um evento repetido incrementa a ocorrência de uma notificação existente em vez de criar outra. Preferências inválidas ou ausentes voltam para o padrão (`true` nas categorias e `300` segundos).

Notas rápidas:

- Use caminhos absolutos; o aplicativo não depende de expansão de `~` nos valores salvos.
- Chaves de API ficam só neste arquivo local e não aparecem em manifestos, relatórios ou logs. Não cole segredos em notas ou alertas: conteúdo de investigação inserido pelo analista pode ser incluído em relatórios e evidências.
- `yara_timeout_seconds` vale por arquivo; não há limite de tempo para a varredura inteira. Varrer `/` completo é lento e gera muitos erros de permissão — prefira caminhos-alvo e exclusões.
- Os caminhos padrão de `monitor_dirs`, `integrity_paths` e `yara_paths` são exemplos práticos; ajuste conforme o host e o escopo autorizado.

---

## Navegação e uso

### Dashboard

Mostra o estado do host, resumo de alertas por severidade, processos e conexões ativos, além de gráficos de CPU, memória, atividade de rede e alertas ao longo do tempo. As atualizações vêm de coleta real do sistema; não há estatísticas fictícas.

### Monitor ao vivo

Permite iniciar, pausar/encerrar a coleta, ajustar o intervalo, filtrar eventos e exportar os dados para CSV. O monitor observa criação/encerramento de processos, consumo de CPU/memória, conexões e alterações nos diretórios configurados. Pistas heurísticas podem aparecer como eventos de investigação; elas devem ser avaliadas no contexto.

### Explorer de processos

Lista processos com PID, PPID, nome, usuário, CPU, memória, status, início, executável e pistas. Ao selecionar um processo, o painel de detalhes mostra metadados, permissões, hash SHA-256 do executável, processo pai, filhos, conexões, arquivos abertos quando acessíveis e indicadores heurísticos.

Indicadores incluem execução em diretórios temporários, localizações graváveis, relacionamentos suspeitos, permissões incomuns, uso anormal de recursos e conexões de saída. O objetivo é gerar **leads de investigação**, com explicação do motivo do sinal, e não classificar o processo como malvado automaticamente.

### Análise de rede

Mostra conexões ativas, processo associado, origem/destino, porta, estado e IPs de interface. É possível selecionar uma conexão e inspecionar o processo e o executável. A integração com inteligência de ameaças é opcional e limitada a **endereços IP**:

- VirusTotal: consulta de IP.
- AbuseIPDB: consulta de IP com score de abuso.

Nenhum dado de host, processo, arquivo ou evidência é enviado a esses serviços. A consulta só ocorre com chave configurada e autorização explícita (`allow_external_lookup` habilitado). Sem isso, os botões de consulta externa não prosseguem.

### Análise de persistência

Varre mecanismos comuns de persistência Linux e exibe local, nome, dono/grupo, permissões, data de modificação, indicadores e severidade. A cobertura inclui systemd, cron, inicialização de shell, SSH e autostart de desktop.

A presença de uma entrada não equivale a comprometimento: serviços e tarefas legítimas também aparecem. Revise o responsável, o propósito e a origem antes de agir.

### Integridade de arquivos

Permite criar um baseline a partir de caminhos, com exclusões e limite máximo por arquivo. A verificação compara o estado atual com o baseline e classifica alterações como modificadas, adicionadas, removidas ou de metadados. Arquivos grandes demais, symlinks e caminhos inacessíveis podem ser ignorados/registrados, conforme a implementação.

Para ambientes grandes, defina caminhos específicos e exclusões. Um baseline de `/` completo pode ser caro e pouco prático.

### Scanner YARA

Compila regras `.yar` do diretório configurado e varre arquivos e, opcionalmente, executáveis de processos. O resultado mostra regra, tags, arquivo, offsets e strings correspondentes. É possível registrar matches como alertas na investigação selecionada.

A regra de exemplo `LinuxRedline_Sample_Marker` contém a string `LINUXREDLINE_SCAN_MARKER` e serve para validar o fluxo. Para uso real, adicione regras curadas e relevante ao ambiente.

### Centro de investigação

Cria e gerencia investigações, adiciona notas, associa alertas ao caso e mantém contexto forense. A tela inclui listagem de casos, notas, alertas e árvore de investigação. Use notas para registrar hipóteses, fontes e próximos passos.

### Coleta de evidências

Realiza coleta orientada e somente leitura de um instantâneo do sistema, gerando um diretório com artefatos, um manifesto assinado e um registro no banco. Cada coleta recebe:

- **ID único**: `collection_id` (UUIDv4) no manifesto e no banco; o nome do diretório também traz os 8 primeiros caracteres do ID para identificação rápida.
- **Analista responsável**: configurado em **Configurações** (se vazio, cai para o usuário do sistema) e gravado no manifesto e no registro da coleta.
- **Data e hora em UTC**: `collected_at_utc` (e o campo legado `collected_at`) no manifesto e em `03_persistence.json`/`04_findings.json`, além de `created_utc` na lista de processos. Carimbos de coleta não são gravados em hora local.
- **Assinatura Ed25519** sobre os bytes exatos de `manifest.json`, em `manifest.sig.json`. A chave pública correspondente é embutida no manifesto; a privada fica em `keys/manifest-signing.pem` (0600) e é gerada automaticamente no primeiro uso. Manter essa chave segura e fazer backup é responsabilidade do analista: perdê-la impede assinar novas coletas com a mesma identidade (o app geraria uma chave nova, com `key_id` diferente), embora pacotes antigos mantenham a chave pública dentro do próprio manifesto.

Os artefatos incluem, no mínimo:

- `00_system.json` — instantâneo de sistema e recursos;
- `01_processes.csv` — processos no momento da coleta (com `created_utc`);
- `02_network.csv` — conexões de rede ativas;
- `03_persistence.json` — mecanismos de persistência encontrados;
- `04_findings.json` — alertas/notas/achados da investigação;
- `05_integrity.json` — resumo da última verificação de integridade;
- `manifest.json` — metadados, ID, analista, timestamps UTC, SHA-256 e tamanho dos artefatos;
- `manifest.sig.json` — assinatura Ed25519 do manifesto.

O manifesto SHA-256 cobre todos os artefatos, exceto `manifest.json` e `manifest.sig.json` (a assinatura assina o manifesto, que por sua vez assina os artefatos; sem referência circular). A verificação recalcula hashes e tamanhos, detecta arquivos ausentes, divergentes ou a mais, compara o manifesto com a cópia do banco e confere a assinatura. O resultado de cada tentativa é gravado em `evidence_verifications` (UTC, analista, resultado, arquivos verificados, divergências, alteração do manifesto e status da assinatura) e fica disponível no botão **Histórico de verificações** da tela de Evidências.

A exportação (**Exportar pacote completo…** ou `linuxredline export-evidence`) gera um ZIP com a estrutura:

```
<collection_id>/                 pacote original intacto (manifesto, assinatura e artefatos)
_bundle/verification_history.json/.csv
_bundle/export_manifest.json     índice + SHA-256 de cada arquivo do bundle
_bundle/SHA256SUMS.txt
_bundle/README.txt
```

O bundle não altera o pacote original; extrair apenas `<collection_id>` reproduz um pacote verificável de forma independente.

A coleta é de um instantâneo live, não é uma imagem física completa do disco ou da memória. Ela não substitui aquisição forense com ferramentas específicas quando o caso exigir imagem bit a bit.

### Relatórios

Gera um relatório HTML em português a partir de dados reais no momento da geração, incluindo host, processos, rede, integridade, YARA, métricas, notas, alertas e metodologia. O relatório reflete o estado no instante da geração; mudanças posteriores do sistema não são retroativamente incluídas.

---

## Novidades da versão 1.2

- Assinatura digital Ed25519 de cada manifesto (`manifest.sig.json`), com chave pública embutida; verificação obrigatória na coleta nova.
- ID único (`collection_id`, UUIDv4) por coleta, gravado no manifesto, no banco e no nome do diretório.
- Carimbos de coleta em UTC explícito (`collected_at_utc`, `created_utc` em processos).
- Histórico persistente de verificações (`evidence_verifications`) com resultado, analista, hashes e problemas; acesso pela interface e registro automático pelo CLI.
- Identificação do analista responsável nas configurações e no manifesto.
- Exportação em ZIP do pacote completo, com histórico de verificações, `export_manifest.json`, `SHA256SUMS.txt` e README; comando `linuxredline export-evidence`.
- Migração automática de bancos existentes (colunas de coleção/analista) sem perda de dados.

## Novidades da versão 1.1

- Interface reconstruída: navegação com ícones e atalhos (Ctrl+1…0, Ctrl+, e F5), painéis de detalhes, filtros, ordenação numérica, exportação CSV em qualquer tabela (botão direito).
- Investigações: caixa de entrada de alertas, atribuir/remover/excluir alertas, excluir notas e casos.
- Coletas, varreduras e hashes rodam fora da thread da interface.
- Verificação de evidências detecta arquivos a mais e manifesto alterado, também pela linha de comando: `linuxredline verify-evidence <pasta>` (neste versão compara com a cópia no banco e registra o histórico).

---

## Como interpretar alertas: cenários de exemplo

Os avisos do LinuxRedline são pistas de investigação, não vereditos de malware. A severidade expressa o impacto/plausibilidade do achado com a evidência disponível, não uma conclusão automática: um achado "médio" pode ser uma atualização legítima. Antes de agir, correlate com a árvore de processos, o hash do arquivo, a rede, a persistência e os logs do sistema. Não apague nem encerre processos como primeira resposta — preserve evidências e registre o que fez.

| Severidade | Uso típico nos achados |
|---|---|
| Alta | Ação imediata justificada para verificação: binário removido em caminho suspeito, setuid/setgid fora de padrão, processo iniciado por ferramenta de download com executável não padrão. |
| Média | Investigar com calma: executável/script em `/tmp`, conexões externas ativas, consumo anormal de CPU/memória, diretório gravável por outros. |
| Baixa | Contexto a confirmar: diretório gravável por grupo, binário apagado em atualização de pacote. |

### 1. Executável em `/tmp` iniciado por `curl`/`wget`

**O que aparece:** "Execução temporária" (média) quando o executável ou script está em `/tmp`, `/var/tmp` ou `/dev/shm`; "Relacionamento suspeito" (alta) quando o processo foi iniciado por `curl`, `wget`, `nc`, `socat` etc. e o executável não está em diretórios padrão; possivelmente "Rede" (média) se houver conexões externas.

**Como investigar:** pegue o SHA-256 no detalhe do processo (ou em `/proc/<pid>/exe`), verifique assinatura/origem do pacote (`dpkg -S`/`rpm -qf` quando aplicável), o comando e o working directory do pai, a cadeia de processos, os endpoints externos e se o binário foi registrado em autostart/systemd/cron/SSH. Se o arquivo foi apagado, recupere `/proc/<pid>/exe` antes de encerrar o processo.

**Como interpretar:** instaladores e atualizadores legítimos também rodam de temporários. A combinação downloader → executor → conexão externa é um padrão comum de loadagem, mas não é prova: confirme origem, assinatura e comportamento. Escale se o binário for recém-criado, sem assinatura, setuid ou se o destino for suspeito; se for evidência de incidente, colete antes de conter.

### 2. Binário setuid/setgid ou diretório gravável por outros

**O que aparece:** "Permissões elevadas" (alta) quando o executável tem setuid/setgid em execução; "Local gravável" (média ou baixa) quando o diretório do executável é gravável por outros ou por um grupo não-root.

**Como investigar:** confirme a propriedade e o pacote de origem, o modo exato (`ls -l`, `stat`), por que o binário foi executado (pai/cmdline) e compare o hash com o da distro. Ferramentas legítimas do sistema costumam ser setuid (`passwd`, `sudo`, `ping`); o problema é um binário setuid em caminho temporário, em diretório gravável ou sem pacote de origem.

**Como interpretar:** setuid é um mecanismo legítimo de elevação; não seja alarmista com um binário de pacote reconhecível. Trate como alta prioridade quando o caminho é gravável por outros ou o binário não pertence a pacote — nesse caso, um atacante poderia substituir o executável.

### 3. Executável apagado do disco, mas ainda em execução

**O que aparece:** "Binário removido" (alta quando o caminho é temporário/não padrão, baixa quando é atualização de pacote com binário em uso). O nome exibido costuma ter o sufixo ` (deleted)`.

**Como investigar:** copie o binário de `/proc/<pid>/exe` para um local privado antes de matar o processo, calcule o hash e compare com o pacote; verifique logs de auditoria, `lsof`/`dmesg` e quem removeu o arquivo. Atualizações de pacote causam isso com frequência (o binário em uso é trocado no disco); um binário temporário apagado sem pacote é mais suspeito.

**Como interpretar:** o sufixo indica que o inode ainda está aberto, não necessariamente que o processo é malicioso. A recuperação pelo `/proc` é o passo forense correto; encerrar o processo prematuro pode destruir a evidência.

### 4. Processo com conexões externas persistentes

**O que aparece:** "Rede" (média) quando o processo mantém conexões `ESTABLISHED` ou `SYN_SENT` para IPs públicos. A listagem de rede também mostra estado, porta local/remota e processo.

**Como investigar:** olhe o IP/porta de destino, a duração/frequência, o executável e o pai do processo, e compare com tráfego conhecido (navegador, atualizadores). Consultas de VT/AbuseIPDB são opcionais, só para IP e somente com chave e autorização configuradas; elas descrevem a reputação do endereço, não a intenção do processo.

**Como interpretar:** quase todo cliente tem conexões externas. O alerta merece correlação: um processo em `/tmp` com conexão para porta incomum é diferente de um browser em uma conexão CDN. Use a severidade para priorizar, não para encerrar a análise.

### 5. Alterações em baseline de integridade

**O que aparece:** resultados "modificado", "ausente" ou "extra" com hash/tamanho distintos, conforme o tipo de divergência.

**Como investigar:** confirme o arquivo e o hash, veja se a mudança é esperada (atualização de pacote, mudança de configuração, log rotativo) e correlacione com logs do gerenciador de pacotes e com a janela de tempo. Se não for esperada, preserve cópias antes de qualquer alteração, verifique permissões/proprietário e trate como incidente até se provar o contrário.

**Como interpretar:** o baseline cobre apenas os caminhos e o limite de tamanho configurados, respeitando as exclusões; arquivos fora desse escopo não aparecem. Um resultado "ok" não prova que o host inteiro está intacto.

### 6. Match de YARA

**O que aparece:** o arquivo, a regra e as strings/condições que casaram. YARA é uma detecção baseada em padrões; falsos positivos são comuns.

**Como investigar:** examine o contexto do arquivo (caminho, proprietário, assinatura, hash, prevalence), valide com outras regras ou com o hash e registre a decisão (falso positivo, verdadeiro positivo, investigar). Não exclua arquivos automaticamente.

**Como interpretar:** um match aumenta a suspeita e justifica verificação; não substitui análise de comportamento. Se o match vier de executável de processo, recupere o binário e colete as conexões antes de qualquer ação.

### Checklist rápido

1. Qual é o hash SHA-256 e de onde veio o arquivo?
2. Quem é o pai/filho e qual foi o comando que o iniciou?
3. Existe conexão externa? Para onde, com que porta e há quanto tempo?
4. O binário/script pertence a pacote ou é esperado no caminho?
5. Há persistência (systemd, cron, shell, SSH, autostart) ou logs que confirmem a execução?

Se as respostas apontam para origem desconhecida, binário em caminho temporário e persistência, trate como incidente: isole o host se o escopo autorizar, colete evidências e documente cada ação.

---

## Fluxo de trabalho sugerido

1. **Crie uma investigação** no Centro de investigação e defina o escopo/autorização.
2. **Registre notas** com objetivos, fontes e hipóteses.
3. **Analise o host** no Dashboard e no Explorer de processos; priorize processos em caminhos temporários, com permissões incomuns ou relacionamentos suspeitos.
4. **Revise rede** e, se necessário, faça consultas apenas de IP com autorização.
5. **Verifique persistência** para serviços, timers, cron, shell, SSH e autostart.
6. **Crie um baseline de integridade** antes de mudanças, ou verifique contra um baseline existente.
7. **Execute YARA** com regras relevantes e registre matches como alertas.
8. **Colete evidências**, valide o manifesto/assinatura, revise o histórico de verificações e exporte o pacote completo quando precisar entregá-lo.
9. **Gere o relatório** e mantenha o pacote de evidências junto com o relatório e o banco, se necessário para a próxima fase.

---

## Arquitetura

O núcleo foi separado da interface quando possível, para permitir testes sem display e manter workers pequenos.

```text
linuxredline/
├── app.py                 # ponto de entrada, argparse, QApplication e MainWindow
├── config.py              # configuração JSON, caminhos padrão e permissões
├── core/
│   ├── db.py              # SQLite: investigações, notas, alertas, métricas,
│   │                      # eventos de monitor, baselines, evidências e verificações
│   ├── models.py          # dataclasses de domínio
│   ├── hostinfo.py        # coleta de host, discos, CPU, memória e uptime
│   ├── network.py         # conexões, endpoints locais e formatação
│   ├── processes.py       # coleta e avaliação heurística de processos
│   ├── persistence.py     # scanner de persistência
│   ├── integrity.py       # baselines e verificação de integridade
│   ├── yara_scan.py       # compilação e varredura YARA
│   ├── threatintel.py     # cliente opcional de IP para VT/AbuseIPDB
│   ├── monitor.py         # motor de monitoramento sem dependência de Qt
│   ├── signing.py         # chaves Ed25519 e assinatura/verificação de manifestos
│   ├── evidence.py        # coleta, manifesto assinado, ID/UTC/analista e verificação
│   ├── export.py          # bundle completo em ZIP com histórico e hashes
│   └── reports.py         # contexto e geração do relatório HTML
├── ui/
│   ├── main_window.py     # janela, sidebar, navegação e status
│   ├── sidebar.py         # navegação lateral
│   ├── theme.py           # tema escuro e stylesheet
│   ├── widgets.py         # componentes reutilizáveis
│   └── pages/             # páginas por funcionalidade
├── templates/
│   └── report.html.j2     # modelo HTML do relatório
├── rules/
│   └── linuxredline_example.yar
└── tests/                 # diretório de testes (pytest)
```

Pontos de arquitetura relevantes:

- Coletores, scanners, banco e relatórios trabalham com dados e retornos simples; as páginas Qt fazem a apresentação.
- Trabalhos longos usam `QThread`/workers com sinais de resultado; widgets são atualizados na thread da interface.
- O banco SQLite é acessado por um `Database` com lock reentrante e WAL.
- A configuração é separada dos dados e do código.
- O manifesto de evidências é gerado após a coleta e cobre os artefatos, exceto ele mesmo.
- A regra YARA de exemplo e o template de relatório são dados de pacote, embutidos na instalação.

---

## Banco de dados

O SQLite guarda, entre outros:

- investigações;
- notas;
- alertas (com chave de deduplicação, ocorrências e dados opcionais);
- métricas;
- eventos de monitoramento;
- baselines de integridade e entradas de arquivos;
- coletas de evidências.

O schema está em `linuxredline/core/db.py`. O banco é criado/atualizado pelo aplicativo; para investigações sérias, faça backup do arquivo SQLite e dos diretórios de evidência/relatórios.

---

## Testes e validação

O projeto usa `pytest` para testes automáticos e `pyproject.toml` já contém a configuração de `testpaths = ["tests"]` e o extra `test`.

```bash
python -m pip install -e ".[test]"
pytest
```

A suíte em `tests/` cobre o núcleo e os principais fluxos da interface (executada offscreen). Para rodar a interface sem display:

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python ...
```

Ao testar interface, evite fechar a janela com threads de varredura em execução; espere a conclusão ou encerre o processo de forma controlada.

---

## Solução de problemas: erro do Qt xcb e `libxcb-cursor0`

Este erro aparece quando o PySide6/Qt consegue encontrar o plugin `xcb`, mas ele depende de uma biblioteca do sistema que não está instalada:

```text
qt.qpa.plugin: From 6.5.0, xcb-cursor0 or libxcb-cursor0 is needed to load the Qt xcb platform plugin.
qt.qpa.plugin: Could not load the Qt platform plugin "xcb" in "" even though it was found.
This application failed to start because no Qt platform plugin could be initialized.
```

Isso é uma falha de dependência do sistema, não um erro de código do LinuxRedline. A instalação das dependências Python dentro do venv não substitui bibliotecas nativas do sistema.

### 1. Instalar a biblioteca no Ubuntu/Debian

```bash
sudo apt update
sudo apt install libxcb-cursor0
```

Depois execute o programa normalmente:

```bash
cd /home/lucas/Documentos/projects/linuxredline
source .venv/bin/activate
linuxredline
```

Se o pacote não existir no repositório, atualize o sistema/verifique os repositórios habilitados. Evite instalar pacotes arbitrários apenas para contornar a mensagem.

Em outras distribuições:

```bash
# Fedora
sudo dnf install xcb-util-cursor

# Arch
sudo pacman -S xcb-util-cursor
```

### 2. Confirmar que existe uma sessão gráfica

Instalar a biblioteca não cria uma tela. Verifique:

```bash
echo "$DISPLAY"
echo "$WAYLAND_DISPLAY"
```

Se ambos estiverem vazios, não há sessão gráfica ativa. Nesse caso:

- execute o LinuxRedline na máquina com interface gráfica; ou
- em SSH, use encaminhamento X11 (`ssh -X`), X2Go ou VNC, conforme o ambiente; ou
- em servidor headless, use uma solução de desktop remoto/virtual se precisar realmente de uma interface.

`QT_QPA_PLATFORM=offscreen` não abre janela para o usuário; ele serve apenas para testes automatizados sem display.

### 3. Tentar o plugin Wayland, se aplicável

Em uma sessão Wayland, pode ser útil forçar o plugin Wayland:

```bash
QT_QPA_PLATFORM=wayland linuxredline
```

Se isso também falhar, instale/corrija a dependência `xcb` descrita acima e tente novamente sem a variável, para usar o caminho padrão:

```bash
unset QT_QPA_PLATFORM
linuxredline
```

### 4. Verificar uma variável indevida de ambiente

Se `QT_QPA_PLATFORM` estiver definida como algo inesperado, o Qt pode tentar um plugin inadequado:

```bash
echo "$QT_QPA_PLATFORM"
```

Se estiver definida, remova para a sessão atual e teste:

```bash
unset QT_QPA_PLATFORM
linuxredline
```

Não use `offscreen` ou `minimal` para uso normal esperando uma janela visível.

### 5. Confirmar que a biblioteca ficou disponível

```bash
ldconfig -p | grep libxcb-cursor
```

Deve aparecer algo relacionado a `libxcb-cursor.so.0`. Se não aparecer, a instalação não pegou corretamente (ou o sistema ainda não atualizou o cache); repita a instalação e teste em um novo processo/terminal.

### 6. Se o erro continuar

- Execute o comando diretamente no terminal, sem `sudo`, a menos que seja realmente necessário. `sudo` pode remover variáveis de exibição e mudar o ambiente gráfico.
- Confirme que está usando o ambiente correto:

```bash
cd /home/lucas/Documentos/projects/linuxredline
source .venv/bin/activate
which linuxredline
linuxredline --version
```

- Em contêineres, imagens mínimas e servidores, pode ser necessário instalar o conjunto de bibliotecas de desktop/X11 ou executar dentro de uma sessão gráfica. Apenas instalar `libxcb-cursor0` pode não ser suficiente se não houver `DISPLAY`/`WAYLAND_DISPLAY`.
- O “Abortado (imagem do núcleo gravada)” é uma consequência do abort do Qt; não é a causa. Após corrigir a dependência, reinicie o processo.
- Se o erro persistir, colete a saída completa de `linuxredline` no terminal, o resultado de `echo "$DISPLAY"`, `echo "$WAYLAND_DISPLAY"` e `ldconfig -p | grep libxcb-cursor`.

---

## Limitações conhecidas

- LinuxRedline é uma ferramenta de análise live/orientada a evidências, não um software de aquisição física completa. Para casos que exijam imagem bit a bit ou captura de memória, use ferramentas específicas e procedimentos de cadeia de custódia.
- O acesso a arquivos, processos e conexões depende de permissões, ambiente e capacidades do kernel/psutil. Alguns dados podem estar indisponíveis.
- Heurísticas e regras YARA produzem pistas; falsos positivos são esperados. Nenhum resultado deve ser tratado como veredito automático.
- A varredura de diretórios pode ser custosa em árvores grandes. Use caminhos, exclusões e limites adequados.
- O timeout do YARA é por arquivo; não há limite de tempo para a varredura inteira.
- Ao fechar a janela durante uma varredura longa, a aplicação espera a tarefa terminar; ainda não há botão de cancelamento.
- O relatório é gerado a partir de dados no instante da geração; ele não é um snapshot histórico completo do host.
- Não há telemetria externa embutida. A única saída externa prevista é a consulta opcional de IP para inteligência de ameaças, somente com autorização.

---

## Segurança e uso responsável

- Execute em ambientes autorizados. A ferramenta lê e analisa dados do sistema; ela não deve ser usada para acesso não autorizado.
- Prefira executar com o mínimo de privilégios necessário. Use root apenas quando a coleta exigir e entenda o risco.
- Proteja o banco, as evidências e os relatórios: podem conter informações sensíveis, credenciais vazadas ou dados pessoais.
- Mantenha o `config.json` protegido (`0600`). Não compartilhe chaves de API por canal informal.
- Faça backup do banco e dos pacotes de evidência antes de operações destrutivas ou migrações.
- Registre a origem, o horário e o procedimento das coletas quando o caso exigir rastreabilidade.
- Valide sempre os achados com múltiplas fontes e contexto antes de tirar conclusões.

---

## Estrutura de contribuição

- Alterações de regra de negócio devem ficar em `linuxredline/core`, sem acoplamento a Qt.
- Alterações de interface devem ser validadas com smoke offscreen e, quando possível, testes automatizados.
- Evite adicionar dependências desnecessárias; a stack já cobre a necessidade principal.
- Ao mudar o schema do banco, verifique migrações/compatibilidade e backups.
- Inclua fixtures temporárias (`tmp_path`) para testes de integridade, persistência, YARA, evidências e relatórios.

---

## Licença

Licença a definir antes da distribuição. Este README descreve o estado do projeto e não constitui garantia de idoneidade forense, legal ou de segurança para um caso específico.