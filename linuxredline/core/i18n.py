"""Runtime localisation.

English is the source and default language; Portuguese (pt-BR) is shipped as a
translation catalog.  Call ``t()`` with user-facing text and pass ``{placeholders}``
as keyword arguments when the text is dynamic.  Unknown strings fall back to the
English source, so a missing translation can never leak a half-translated UI.
"""

from __future__ import annotations

from typing import Any

LANGUAGES: dict[str, str] = {"en": "English", "pt-BR": "Português"}
DEFAULT_LANGUAGE = "en"

_TRANSLATIONS: dict[str, dict[str, str]] = {
    "pt-BR": {
        "Settings": "Configurações",
        "Refresh intervals, scan scope, API keys and data locations.":
            "Intervalos de atualização, escopo de varredura, chaves de API e locais de dados.",
        "Restore defaults": "Restaurar padrões",
        "Save changes": "Salvar alterações",
        "Update": "Atualização",
        "File integrity": "Integridade de arquivos",
        "YARA": "YARA",
        "Threat intelligence (optional)": "Inteligência de ameaças (opcional)",
        "Identification and signing": "Identificação e assinatura",
        "Local data": "Dados locais",
        "Interface": "Interface",
        "Language": "Idioma",
        "English": "English",
        "Português": "Português",
        "Overview": "Visão geral",
        "Processes": "Processos",
        "Live monitor": "Monitor ao vivo",
        "Watched directories": "Diretórios observados",
        "Paths": "Caminhos",
        "Exclusions (comma separated)": "Exclusões (separadas por vírgula)",
        "Maximum size": "Tamanho máximo",
        "Rules directory": "Diretório de regras",
        "Targets (comma separated)": "Alvos (separados por vírgula)",
        "Timeout per file": "Timeout por arquivo",
        "Include process executables": "Incluir executáveis de processos",
        "VirusTotal key": "Chave VirusTotal",
        "AbuseIPDB key": "Chave AbuseIPDB",
        "Authorize external lookups for the selected IP":
            "Autorizar consultas externas para o IP selecionado",
        "Keys are stored in config.json with 0600 permission, unencrypted. "
        "Each lookup asks for confirmation.":
            "As chaves ficam em config.json com permissão 0600, sem criptografia. "
            "Cada consulta pede confirmação.",
        "Responsible analyst": "Analista responsável",
        "Ed25519 key (PEM)": "Chave Ed25519 (PEM)",
        "The private key is generated automatically on first use and stored with 0600 permission. "
        "Each manifest embeds the public key, allowing the package to be verified on another machine.":
            "A chave privada é gerada automaticamente no primeiro uso e fica com permissão 0600. "
            "Cada manifesto embute a chave pública, permitindo verificar o pacote em outra máquina.",
        "SQLite database": "Banco SQLite",
        "Evidence": "Evidências",
        "Reports": "Relatórios",
        "Open data directory": "Abrir diretório de dados",
        "Configuration: {path}": "Configuração: {path}",
        "The YARA rules directory does not exist.": "O diretório de regras YARA não existe.",
        "Settings saved.": "Configurações salvas.",
        "Failed to save: {error}": "Falha ao salvar: {error}",
        "Restore all settings? API keys will be cleared.":
            "Restaurar todas as configurações? As chaves de API serão apagadas.",
        "Defaults restored.": "Padrões restaurados.",
        "Analysis": "Análise",
        "Case": "Caso",
        "YARA Scanner": "Scanner YARA",
        "Investigations": "Investigações",
        "   v{version}  ·  read-only": "   v{version}  ·  somente leitura",
        "F5/Ctrl+R refresh  ·  Ctrl+1…0 navigate  ":
            "F5/Ctrl+R atualiza  ·  Ctrl+1…0 navega  ",
        "Critical": "Crítica",
        "High": "Alta",
        "Medium": "Média",
        "Low": "Baixa",
        "Applies immediately.": "Aplica-se imediatamente.",
        "LinuxRedline {version}  ·  Database: {path}": "LinuxRedline {version}  ·  Banco: {path}",
        "Waiting for running tasks before applying the new language...":
            "Aguarde as tarefas em andamento antes de aplicar o novo idioma...",
        "Waiting for running tasks before closing...": "Aguardando tarefas em andamento antes de fechar...",
        "Failed to update the page: {exc}": "Falha ao atualizar a página: {exc}",
        "Host": "Host",
        "Hostname": "Hostname",
        "Distribution": "Distribuição",
        "Kernel": "Kernel",
        "User": "Usuário",
        "Uptime": "Uptime",
        "Last investigation": "Última investigação",
        "Disk /": "Disco /",
        "Memory": "Memória",
        "Connections": "Conexões",
        "Alerts": "Alertas",
        "total usage": "uso total",
        "{used} of {total}": "{used} de {total}",
        "{free} free": "{free} livres",
        "visible": "visíveis",
        "inet sockets": "sockets inet",
        "{count} critical or high": "{count} críticos ou altos",
        "None": "Nenhuma",
        "Updated at {time}": "Atualizado às {time}",
        "Collection failed: {exc}": "Falha na coleta: {exc}",
        "Network traffic": "Tráfego de rede",
        "sent + received, KB/s": "envio + recepção, KB/s",
        "Accumulated alerts": "Alertas acumulados",
        "total in database": "total no banco",
        "Alerts by severity": "Alertas por severidade",
        "Recent alerts": "Alertas recentes",
        "Double-click opens the investigation center.": "Duplo clique abre o centro de investigações.",
        "No alerts recorded. Scan processes, persistence or YARA to begin.":
            "Nenhum alerta registrado. Varra processos, persistência ou YARA para começar.",
        "Severity": "Severidade",
        "When": "Quando",
        "Category": "Categoria",
        "Title": "Título",
        "Severity = verification priority, not a verdict.": "Severidade = prioridade de verificação, não veredito.",
        "Refresh": "Atualizar",
        "Host state, alerts and trends collected in real time.":
            "Estado do host, alertas e tendências coletadas em tempo real.",
        "Live monitor": "Monitor ao vivo",
        "Processes, connections and directory changes. Keeps running while you use other screens.":
            "Processos, conexões e alterações de diretórios. Continua rodando enquanto você usa outras telas.",
        "Start": "Iniciar",
        "Pause": "Pausar",
        "Stop": "Parar",
        "Resume": "Retomar",
        "Events in session": "Eventos na sessão",
        "Suspicious events": "Suspeitas",
        "Watched directories": "Diretórios observados",
        "Interval": "Intervalo",
        "Filter by process, PID or message…": "Filtrar por processo, PID ou mensagem…",
        "Export CSV": "Exportar CSV",
        "Clear": "Limpar",
        "Time": "Hora",
        "Type": "Tipo",
        "Process": "Processo",
        "Message": "Mensagem",
        "No events. Start monitoring to observe the host.": "Nenhum evento. Inicie o monitoramento para observar o host.",
        "Monitoring interrupted: {error}": "Monitoramento interrompido: {error}",
        "Heuristic monitoring clue.": "Pista heurística de monitoramento.",
        "No events to export.": "Não há eventos para exportar.",
        "Export events": "Exportar eventos",
        "Export failed: {exc}": "Exportação falhou: {exc}",
        "Events exported to {path}": "Eventos exportados para {path}",
        "Stopped": "Parado",
        "Live": "Ao vivo",
        "Paused": "Pausado",
        "Error": "Erro",
        "All events": "Todos os eventos",
        "Files": "Arquivos",
        "Process started": "Processo iniciado",
        "Process exited": "Processo encerrado",
        "File created": "Arquivo criado",
        "File modified": "Arquivo modificado",
        "File deleted": "Arquivo removido",
        "Network": "Rede",
        "Active connections, associated processes and optional threat intelligence.":
            "Conexões ativas, processos associados e inteligência de ameaças opcional.",
        "Auto-refresh": "Atualização automática",
        "Privileged scan": "Varredura privilegiada",
        "Uses 'ss' via pkexec to see sockets of all users; may ask for your password. "
        "Uncheck to use /proc only, without privileges.":
            "Usa 'ss' via pkexec para ver sockets de todos os usuários; pode pedir sua senha. "
            "Desmarque para usar apenas /proc, sem privilégios.",
        "External": "Externas",
        "Listening": "Escutando",
        "Local addresses": "Endereços locais",
        "Filter by process, PID, address or port…": "Filtrar por processo, PID, endereço ou porta…",
        "No connections match the filter.": "Nenhuma conexão corresponde ao filtro.",
        "Select a connection to inspect the process and look up the IP.":
            "Selecione uma conexão para inspecionar o processo e consultar o IP.",
        "public destination": "destino público",
        "open ports": "portas abertas",
        "loopback only": "só loopback",
        "Protocol": "Protocolo",
        "Local": "Local",
        "Remote": "Remoto",
        "State": "Estado",
        "Destination": "Destino",
        "Yes": "Sim",
        "No": "Não",
        "PID unavailable (mapping all sockets may require privileges).":
            "PID indisponível (mapear todos os sockets pode exigir privilégios).",
        "Name": "Nome",
        "User": "Usuário",
        "Executable": "Executável",
        "Command": "Comando",
        "Access denied": "acesso negado",
        "SHA-256 of the executable": "SHA-256 do executável",
        "Calculating…": "Calculando…",
        "Unavailable": "não disponível",
        "Process exited or inaccessible.": "Processo encerrado ou inacessível.",
        "Threat intelligence": "Inteligência de ameaças",
        "Only external destinations can be queried.": "Somente destinos externos podem ser consultados.",
        "Copy address": "Copiar endereço",
        "Copy IP": "Copiar IP",
        "Only the IP is sent, after your confirmation.": "Apenas o IP é enviado, após sua confirmação.",
        "Add the key and allow lookups in Settings.": "Cadastre a chave e autorize consultas em Configurações.",
        "Authorize external lookup": "Autorizar consulta externa",
        "Send only the IP {ip} to {name}?\n\nNo system or evidence data will be sent.":
            "Enviar somente o IP {ip} para a {name}?\n\nNenhum dado do sistema ou evidência será enviado.",
        "Querying {name}…": "Consultando {name}…",
        "Query failed: {error}": "Falha na consulta: {error}",
        "VirusTotal: {malicious} malicious, {suspicious} suspicious, {clean} clean, "
        "{undetected} undetected\nCountry {country} · ASN {asn} · {owner}":
            "VirusTotal: {malicious} maliciosos, {suspicious} suspeitos, {clean} inofensivos, "
            "{undetected} sem detecção\nPaís {country} · ASN {asn} · {owner}",
        "AbuseIPDB: abuse score {score}/100, {reports} reports\n"
        "Country {country} · ISP {isp} · Domain {domain}":
            "AbuseIPDB: pontuação de abuso {score}/100, {reports} denúncias\n"
            "País {country} · ISP {isp} · Domínio {domain}",
        "{ip}: {text}": "{ip}: {text}",
        "All": "Todas",
        "Loopback": "Loopback",
        "Evidence": "Evidências",
        "Read-only signed collection with Ed25519, unique ID, UTC, verification history and full export.":
            "Coleta somente leitura assinada em Ed25519, com ID único, UTC, histórico de verificações e exportação completa.",
        "File integrity": "Integridade de arquivos",
        "Create a SHA-256 baseline and verify what changed, appeared or disappeared.":
            "Crie uma baseline SHA-256 e depois verifique o que mudou, surgiu ou sumiu.",
        "Investigations": "Investigações",
        "Organize cases, assign alerts and record notes.": "Organize casos, atribua alertas e registre notas.",
        "Persistence": "Persistência",
        "systemd, cron, shell startup, SSH keys and desktop autostart.":
            "systemd, cron, inicialização de shell, chaves SSH e autostart de desktop.",
        "Processes": "Processos",
        "Inventory, forensic details, SHA-256 hash and heuristic clues.":
            "Inventário, detalhes forenses, hash SHA-256 e pistas heurísticas.",
        "Reports": "Relatórios",
        "HTML report with notes, alerts and host state at generation time.":
            "Relatório HTML com notas, alertas e o estado do host no momento da geração.",
        "YARA Scanner": "Scanner YARA",
        "Compile rules and scan files and process executables.":
            "Compile regras e varra arquivos e executáveis de processos.",
        "Files": "Arquivos",
        "Paths": "Caminhos",
        "Status": "Status",
        "Path": "Caminho",
        "Size": "Tamanho",
        "SHA-256": "SHA-256",
        "Details": "Detalhes",
        "No changes to show.": "Sem alterações para mostrar.",
        "Could not save scope: {error}": "Não foi possível salvar o escopo: {error}",
        " files": " arquivos",
        "Cancelling…": "Cancelando…",
        "Integrity operation cancelled.": "Operação de integridade cancelada.",
        "Add at least one path to the scope.": "Adicione ao menos um caminho no escopo.",
        "New baseline": "Nova baseline",
        "Name:": "Nome:",
        'Baseline "{name}" created with {count} files. Skipped: {large} large, {symlinks} symlinks; {errors} errors.':
            'Baseline "{name}" criada com {count} arquivos. Ignorados: {large} grandes, {symlinks} links; '
            "{errors} erros.",
        "content changed: {old} → {new} (mtime {mtime})": "conteúdo alterado: {old} → {new} (mtime {mtime})",
        "mode {old} → {new}, owner {uid}:{gid} → {nuid}:{ngid}":
            "modo {old} → {new}, dono {uid}:{gid} → {nuid}:{ngid}",
        "new file (mtime {mtime})": "arquivo novo (mtime {mtime})",
        "no longer exists": "não existe mais",
        "exists but could not be read (permission or size)":
            "existe, mas não pôde ser lido (permissão ou tamanho)",
        "{count} modified": "{count} modificados",
        "{count} added": "{count} adicionados",
        "{count} removed": "{count} removidos",
        "{count} metadata changed": "{count} com metadados alterados",
        "{count} unverified": "{count} não verificados",
        "{count} unchanged": "{count} inalterados",
        "\n{count} access error(s).": "\n{count} erro(s) de acesso.",
        "Verification complete: {count} change(s).": "Verificação concluída: {count} alteração(ões).",
        "Delete baseline": "Excluir baseline",
        'Delete "{name}" permanently?': 'Excluir "{name}" definitivamente?',
        "Integrity failed: {error}": "Falha na integridade: {error}",
        "Exclusions (comma)": "Exclusões (vírgula)",
        "Baselines": "Baselines",
        "Next baseline scope": "Escopo da próxima baseline",
        "Verification results": "Resultado da verificação",
        "No verification performed.": "Nenhuma verificação realizada.",
        "Filter by PID, name, user, executable or arguments…": "Filtrar por PID, nome, usuário, executável ou argumentos…",
        "Show only leads": "Somente com pistas",
        "Risk": "Risco",
        "CPU %": "CPU %",
        "Mem %": "Mem %",
        "PPID": "PPID",
        "Started": "Iniciado",
        "Executable": "Executável",
        "No process matches the filter.": "Nenhum processo corresponde ao filtro.",
        "Select a process to see hash, hierarchy, connections, open files and clues.":
            "Selecione um processo para ver hash, hierarquia, conexões, arquivos abertos e pistas.",
        "Failed to collect processes: {error}": "Falha ao coletar processos: {error}",
        "{shown} of {total} · {leads} with leads · {time}": "{shown} de {total} · {leads} com pistas · {time}",
        "Loading details and calculating SHA-256…": "Carregando detalhes e calculando SHA-256…",
        "Executable not accessible": "Executável não acessível",
        "Copy SHA-256": "Copiar SHA-256",
        "Copy command": "Copiar comando",
        "Reload": "Recarregar",
        "Heuristic clues ({count})": "Pistas heurísticas ({count})",
        "No indication for this process right now.": "Nenhuma indicação para este processo neste momento.",
        "Clues guide the investigation; they are not a malware verdict.":
            "Pistas orientam a investigação; não são veredito de malware.",
        "Identity": "Identidade",
        "Command line": "Linha de comando",
        "Parent": "Pai",
        "Threads": "Threads",
        "CPU / Memory": "CPU / Memória",
        "Mode": "Modo",
        "setuid / setgid": "setuid / setgid",
        "Child processes ({count})": "Processos filhos ({count})",
        "No direct children.": "Nenhum filho direto.",
        "Connections ({count})": "Conexões ({count})",
        "No connections returned or access denied.": "Nenhuma conexão retornada ou acesso negado.",
        "Open files ({count})": "Arquivos abertos ({count})",
        "No accessible files.": "Nenhum arquivo acessível.",
        "Failed to register alert: {error}": "Falha ao registrar alerta: {error}",
        "Alert #{id} registered. Assign it in Investigations.": "Alerta #{id} registrado. Atribua-o em Investigações.",
        "New investigation": "Nova investigação",
        "E.g. Web server incident — December": "Ex.: Incidente servidor web — dezembro",
        "Scope, authorization and hypotheses": "Escopo, autorização e hipóteses",
        "Enter a name.": "Informe um nome.",
        "Cases": "Casos",
        "Delete case": "Excluir caso",
        "Inbox": "Caixa de entrada",
        "Assign to case": "Atribuir ao caso",
        "Remove from case": "Remover do caso",
        "No alerts here.": "Nenhum alerta aqui.",
        "Select an alert to read the full description.": "Selecione um alerta para ler a descrição completa.",
        "New note: observed facts, hypotheses, next steps…": "Nova nota: fatos observados, hipóteses, próximos passos…",
        "Add note": "Adicionar nota",
        "No notes recorded.": "Nenhuma nota registrada.",
        "Alerts": "Alertas",
        "Notes": "Notas",
        "No description.": "Sem descrição.",
        "Created at {time}": "Criado em {time}",
        "Assign goes to:": "Atribuir vai para:",
        "Create a case to assign alerts.": "Crie um caso para atribuir alertas.",
        "Source": "Origem",
        "First seen": "Primeira vez",
        "Assign alert": "Atribuir alerta",
        "Investigation:": "Investigação:",
        'Alert assigned to "{name}".': 'Alerta atribuído a "{name}".',
        "Delete this alert permanently?": "Excluir este alerta definitivamente?",
        "Write the note before adding.": "Escreva a nota antes de adicionar.",
        "Failed to save note: {error}": "Falha ao salvar nota: {error}",
        "Delete this note permanently?": "Excluir esta nota definitivamente?",
        "An investigation with this name already exists.": "Já existe uma investigação com esse nome.",
        "Delete investigation": "Excluir investigação",
        "Delete the case and its notes? Alerts return to the inbox.":
            "Excluir o caso e suas notas? Os alertas voltam para a caixa de entrada.",
        "New report": "Novo relatório",
        "Output file": "Arquivo de saída",
        "Browse…": "Procurar…",
        "Generate report": "Gerar relatório",
        "Generated this session": "Gerados nesta sessão",
        "No reports generated in this session.": "Nenhum relatório gerado nesta sessão.",
        "Open report": "Abrir relatório",
        "report_{timestamp}.html": "relatorio_{timestamp}.html",
        "Create an investigation to generate reports.": "Crie uma investigação para poder gerar relatórios.",
        "This case has {alerts} alert(s) and {notes} note(s), updated at {time}.":
            "Este caso tem {alerts} alerta(s) e {notes} nota(s), atualizado em {time}.",
        "Save report": "Salvar relatório",
        "Choose the investigation and output file.": "Escolha a investigação e o arquivo de saída.",
        "Generating...": "Gerando...",
        "Failed to generate: {error}": "Falha ao gerar: {error}",
        "Report generated at {path}": "Relatório gerado em {path}",
        "The file is not available.": "O arquivo não está disponível.",
        "Could not open {path}": "Não foi possível abrir {path}",
        "Component": "Componente",
        "Detail": "Detalhe",
        "OK": "OK",
        "Warning": "Atenção",
        "LinuxRedline — first-run setup": "LinuxRedline — primeira configuração",
        "Welcome to LinuxRedline": "Bem-vindo ao LinuxRedline",
        "Quick setup to start a digital investigation safely.": "Configuração rápida para começar uma investigação digital de forma segura.",
        "LinuxRedline collects read-only host information, records hashes and signatures and keeps an auditable history.":
            "O LinuxRedline coleta informações somente leitura do host, registra hashes e assinaturas e mantém um histórico auditável.",
        "• Check dependencies and permissions without changing the system.": "• Verifique dependências e permissões sem alterar o sistema.",
        "• Choose the investigations folder and the monitored directories.":
            "• Escolha a pasta de investigações e os diretórios monitorados.",
        "• Threat-intelligence keys are optional; you can skip.": "• Chaves de inteligência de ameaças são opcionais; você pode pular.",
        "Dependency check": "Verificação de dependências",
        "Libraries required by the application.": "Bibliotecas exigidas pelo aplicativo.",
        "Permission check": "Verificação de permissões",
        "Data and investigation folders must be writable.": "Pastas de dados e investigação precisam ser graváveis.",
        "The application does not require root. If a folder is not writable, choose another or adjust the system permissions.":
            "O aplicativo não exige root. Se uma pasta não for gravável, escolha outra ou ajuste as permissões do sistema.",
        "Investigation directory": "Diretório de investigação",
        "Where metadata and cases will be organized.": "Onde os metadados e casos serão organizados.",
        "Folder": "Pasta",
        "The folder will be created if it does not exist. Evidence remains in Settings → Local data.":
            "A pasta será criada se não existir. As evidências continuam em Configurações → Dados locais.",
        "Watched directories and sampling interval.": "Diretórios observados e intervalo entre amostragens.",
        "Directories (comma)": "Diretórios (vírgula)",
        "Interval (seconds)": "Intervalo (segundos)",
        "Live monitoring can be started later on the Live monitor page.":
            "O monitoramento ao vivo pode ser iniciado depois, na página Monitor ao vivo.",
        "External lookups only for IPs, with explicit authorization.":
            "Consultas externas só para IPs, com autorização explícita.",
        "You can skip this step. Without keys, local operation continues normally.":
            "Você pode pular esta etapa. Sem chaves, o funcionamento local continua normal.",
        "Review the items before saving the configuration.": "Revise os itens antes de salvar a configuração.",
        "No API key is required. The configuration will be saved with 0600 permissions.":
            "Nenhuma chave de API é obrigatória. A configuração será salva com permissão 0600.",
        "Next": "Avançar",
        "Back": "Voltar",
        "Finish": "Concluir",
        "not set": "não definido",
        "default": "padrão",
        "enabled": "habilitada",
        "optional / not authorized": "opcional/não autorizada",
        "Investigations": "Investigações",
        "Configuration failed": "Falha na configuração",
        "Notification history": "Histórico de notificações",
        "When (UTC)": "Quando (UTC)",
        "Occurrences": "Ocorrências",
        "No notifications recorded.": "Nenhuma notificação registrada.",
        "Created at (UTC)": "Criada em (UTC)",
        "Last occurrence (UTC)": "Última ocorrência (UTC)",
        "Message:": "Mensagem:",
        "Clear history": "Limpar histórico",
        "Clear notifications": "Limpar notificações",
        "Remove the entire notification history?": "Remover todo o histórico de notificações?",
        "Notification history cleared.": "Histórico de notificações limpo.",
        "Nothing to show.": "Nada para mostrar.",
        "Copy cell": "Copiar célula",
        "Copy row": "Copiar linha",
        "Export table as CSV…": "Exportar tabela como CSV…",
        "No rows to export.": "Não há linhas para exportar.",
        "Export failed: {exc}": "Falha ao exportar: {exc}",
        "Exported to {path}": "Exportado para {path}",
        "Click to copy": "Clique para copiar",
        "Add…": "Adicionar…",
        "Remove": "Remover",
        "Add path": "Adicionar caminho",
        "Directory:": "Diretório:",
        "File or directory:": "Arquivo ou diretório:",
        "Invalid path: {path}": "Caminho inválido: {path}",
        "Select a path to remove.": "Selecione um caminho para remover.",
        "Copied to the clipboard.": "Copiado para a área de transferência.",
        "Collecting samples…": "Coletando amostras…",
        "alerts": "alertas",
        "Cancel": "Cancelar",
        "Delete": "Excluir",
        "Verify selected": "Verificar selecionados",
        "Create baseline": "Criar baseline",
        "Delete note": "Excluir nota",
        "Note": "Nota",
        "Delete alert": "Excluir alerta",
        "Verify integrity": "Verificar integridade",
        "Verification history": "Histórico de verificações",
        "Open folder": "Abrir pasta",
        "Export full package…": "Exportar pacote completo…",
        "Package": "Pacote",
        "Collection (UUID)": "Coleta (UUID)",
        "Collected (UTC)": "Coletado (UTC)",
        "Verification": "Verificação",
        "Collect package": "Coletar pacote",
        "Last collection": "Última coleta",
        "Last seen": "Visto por último",
        "present": "presente",
        "missing/unreadable": "ausente/ilegível",
        "Active connections": "Conexões ativas",
        "Assigned alerts": "Alertas atribuídos",
        "Created:": "Criado:",
        "Executive summary": "Resumo executivo",
        "External connections": "Conexões externas",
        "Findings and assigned alerts": "Achados e alertas atribuídos",
        "Generated:": "Gerado em:",
        "ID:": "ID:",
        "Integrity baselines": "Baselines de integridade",
        "Investigation": "Investigação",
        "Host only (no case)": "Somente o host (sem caso)",
        "Description": "Descrição",
        "Create": "Criar",
        "Date/time (UTC)": "Data/hora (UTC)",
        "Collection": "Coleta",
        "Analyst": "Analista",
        "Result": "Resultado",
        "Files verified": "Arquivos verificados",
        "Collected at (UTC)": "Coletado em (UTC)",
        "Signature": "Assinatura",
        "Libraries required by the application.": "Bibliotecas necessárias para o aplicativo.",
        "Investigation notes": "Notas da investigação",
        "Methodology and limitations": "Metodologia e limitações",
        "Alerts without a case yet. Select a case on the left to organize notes.":
            "Alertas sem caso ainda. Selecione um caso à esquerda para organizar as notas.",
        "No alerts assigned to this investigation. Record findings in the investigation center or during analysis.":
            "Nenhum alerta atribuído a esta investigação. Registre achados no centro de investigação ou durante a análise.",
        "No external connections returned at this time.": "Nenhuma conexão externa retornada no momento.",
        "No processes returned.": "Nenhum processo retornado.",
        "Platform:": "Plataforma:",
        "Recent metrics": "Métricas recentes",
        "System overview (generation time)": "Visão geral do sistema (momento da geração)",
        "Tool v": "Ferramenta v",
        "Top processes (CPU)": "Principais processos (CPU)",
        "Updated:": "Atualizado:",
        "Visible processes": "Processos visíveis",
        "No scan performed.": "Nenhuma varredura realizada.",
        "Scan persistence": "Varrer persistência",
        "Register relevant": "Registrar relevantes",
        "Registers medium-or-higher findings shown as alerts.":
            "Registra como alerta os achados de severidade média ou superior exibidos.",
        "Filter by name, location or content…": "Filtrar por nome, local ou conteúdo…",
        "All types": "Todos os tipos",
        "All severities": "Todas as severidades",
        "Click \"Scan persistence\" to inventory this host's persistence mechanisms.":
            'Clique em "Varrer persistência" para inventariar os mecanismos deste host.',
        "Select a finding to see indicators and content.": "Selecione um achado para ver indicadores e conteúdo.",
        "Scanning…": "Varrendo…",
        "Scanning persistence… {current}/{total}": "Varrendo persistência… {current}/{total}",
        "Cancelling…": "Cancelando…",
        "Persistence scan cancelled.": "Varredura de persistência cancelada.",
        "Scan failed.": "Falha na varredura.",
        "Scan cancelled.": "Varredura cancelada.",
        "Scan failed: {error}": "Falha na varredura: {error}",
        "{count} findings · {time}": "{count} achados · {time}",
        "Type": "Tipo",
        "Name": "Nome",
        "Location": "Local",
        "Owner": "Dono",
        "Mode": "Modo",
        "Modified": "Modificado",
        "Owner / group": "Dono / grupo",
        "Permissions": "Permissões",
        "Enabled": "Habilitado",
        "Line": "Linha",
        "Indicators": "Indicadores",
        "File": "Arquivo",
        "Content": "Conteúdo",
        "Register alert": "Registrar alerta",
        "Copy path": "Copiar caminho",
        "No medium or higher finding in the current view.": "Nenhum achado médio ou superior na visão atual.",
        "Failed to register: {error}": "Falha ao registrar: {error}",
        "{count} alert(s) registered.": "{count} alerta(s) registrado(s).",
        "Register all as alerts": "Registrar todos como alertas",
        "Start scan": "Iniciar varredura",
        "Scan configuration": "Configuração da varredura",
        "Rules directory": "Diretório de regras",
        "Search…": "Procurar…",
        "Targets (comma)": "Alvos (vírgula)",
        "Provide at least one target.": "Informe ao menos um alvo.",
        "Ready to scan.": "Pronto para varrer.",
        "Compiling rules and scanning…": "Compilando regras e varrendo…",
        "The scan failed.": "A varredura falhou.",
        "YARA: {error}": "YARA: {error}",
        "No matches to show.": "Nenhuma ocorrência para mostrar.",
        "Select a match to see metadata, strings and offsets.": "Selecione uma ocorrência para ver metadados, strings e offsets.",
        "Rule": "Regra",
        "Rule file": "Arquivo da regra",
        "Tags": "Tags",
        "Strings ({count})": "Strings ({count})",
        "Rule based on condition only.": "Regra baseada apenas em condição.",
        "{count} match(es){shown} in {files} files · {errors} warning(s) · {duration:.1f} s":
            "{count} ocorrência(s){shown} em {files} arquivos · {errors} aviso(s) · {duration:.1f} s",
        " (showing the first 2000)": " (exibindo os 2000 primeiros)",
        "Scanning files": "Varrendo arquivos",
        "Scanning executables": "Varrendo executáveis",
        "{phase}: {current}/{total}": "{phase}: {current}/{total}",
        "{count} match(es) registered.": "{count} alerta(s) registrado(s).",
        'Could not open the database:':
            'Não foi possível abrir o banco de dados:',
        'Investigation name is required.':
            'O nome da investigação é obrigatório.',
        'Note cannot be empty.':
            'A nota não pode ficar vazia.',
        'Invalid severity: {severity}':
            'Severidade inválida: {severity}',
        'Missing signature (legacy package).':
            'Assinatura ausente (pacote legado).',
        'manifest.json not found.':
            'manifest.json não encontrado.',
        'Invalid manifest: {error}':
            'Manifesto inválido: {error}',
        'Manifest does not contain the signing public key.':
            'O manifesto não contém a chave pública de assinatura.',
        'Unreadable signature: {error}':
            'Assinatura ilegível: {error}',
        'manifest.json not found in {path}':
            'manifest.json não encontrado em {path}',
        'Missing or invalid artifacts in package: {names}':
            'Artefatos ausentes ou inválidos no pacote: {names}',
        'The export path cannot be a symbolic link.':
            'O destino da exportação não pode ser um link simbólico.',
        'Choose an export file outside the collection directory.':
            'Escolha um arquivo de exportação fora do diretório da coleta.',
        'Evidence export cancelled.':
            'Exportação de evidências cancelada.',
        'Package failed verification; export aborted:':
            'O pacote falhou na verificação; exportação abortada:',
        'Could not read the generated bundle: {path}':
            'Falha ao ler o pacote gerado: {path}',
        'The generated bundle is inconsistent.':
            'O pacote gerado está inconsistente.',
        'Baseline {id} not found.':
            'Baseline {id} não encontrada.',
        'Path does not exist: {path}':
            'Caminho inexistente: {path}',
        'Process started: {name} (pid {pid})':
            'Processo iniciado: {name} (pid {pid})',
        'Process exited: {name} (pid {pid})':
            'Processo encerrado: {name} (pid {pid})',
        'New file in {directory}: {name}':
            'Arquivo novo em {directory}: {name}',
        'File removed from {directory}: {name}':
            'Arquivo removido de {directory}: {name}',
        'File modified in {directory}: {name}':
            'Arquivo modificado em {directory}: {name}',
        'Pattern: {reason}.':
            'Padrão: {reason}.',
        'remote download piped into a shell':
            'download remoto encadeado com shell',
        'base64 decoding in a pipeline':
            'decodificação base64 em pipeline',
        'possible reverse shell':
            'possível shell reverso',
        'executable in a temporary directory':
            'executável em diretório temporário',
        'reference to a path in /tmp':
            'referência a caminho em /tmp',
        'Cron script is writable by group/others.':
            'Script de cron gravável por grupo/outros.',
        'Periodic cron script; confirm its owner and purpose.':
            'Script periódico do cron; confirme o responsável e o propósito.',
        'Authorized key on record; confirm its owner and purpose.':
            'Chave autorizada registrada; confirme dono e finalidade.',
        'Key with a forced command (command=).':
            'Chave com comando forçado (command=).',
        'Task downloads and runs remote content.':
            'Tarefa baixa e executa conteúdo remoto.',
        'Command references a temporary directory.':
            'O comando referencia um diretório temporário.',
        'Command decodes base64 before running.':
            'Comando decodifica base64 antes de executar.',
        'Command uses a potentially suspicious network/proxy tool.':
            'Comando usa ferramenta de rede/proxy potencialmente suspeita.',
        'Runs at boot.':
            'Executa no boot.',
        'Cron entry found; confirm its owner and purpose.':
            'Entrada de cron encontrada; confirme o responsável e o propósito.',
        'authorized_keys file is writable by group/others.':
            'Arquivo authorized_keys gravável por grupo/outros.',
        'Runs remote content downloaded by curl/wget.':
            'Executa conteúdo remoto baixado por curl/wget.',
        'Executes or references a path in a temporary directory.':
            'Executa ou referencia um caminho em diretório temporário.',
        'Entry marked as Hidden=true.':
            'Entrada marcada como Hidden=true.',
        'Desktop autostart found; confirm whether it is expected.':
            'Autostart de desktop encontrado; confirme se é esperado.',
        'ExecStart points to /tmp, /var/tmp or /dev/shm.':
            'ExecStart aponta para /tmp, /var/tmp ou /dev/shm.',
        'Timer with frequent execution (every minute or more).':
            'Timer com execução frequente (a cada minuto ou mais).',
        'Startup unit found; confirm it is expected on this host.':
            'Unidade de inicialização encontrada; confirme se é esperada neste host.',
        'Cron file is writable by group/others.':
            'Arquivo de cron gravável por grupo/outros.',
        'Check the context, author and origin of the line.':
            'Verifique o contexto, o autor e a origem da linha.',
        '.desktop file is writable by group/others.':
            'Arquivo .desktop gravável por grupo/outros.',
        'Command downloads and runs remote content (curl/wget | shell).':
            'Comando baixa e executa conteúdo remoto (curl/wget | shell).',
        'Unit is writable by group/others.':
            'Unit gravável por grupo/outros.',
        'Systemd unit.':
            'Unidade systemd.',
        'Executable or script in a temporary directory':
            'Executável ou script em diretório temporário',
        'The process executes {locations}. Directories such as /tmp, /var/tmp and /dev/shm are writable by other users and are used by malware, but also by legitimate tools.':
            'O processo executa {locations}. Diretórios como /tmp, /var/tmp e /dev/shm são graváveis por outros usuários e são usados por malware, mas também por ferramentas legítimas.',
        'Check the binary signature, SHA-256 hash, download origin and process parent.':
            'Verifique a assinatura do binário, o hash SHA-256, a origem do download e o processo pai.',
        'Deleted executable still running':
            'Executável apagado ainda em execução',
        '{exe} no longer exists on disk. Package updates cause this, but malware also deletes itself after starting.':
            '{exe} não existe mais no disco. Atualizações de pacotes causam isso, mas malware também se apaga após iniciar.',
        'Recover the binary from /proc/<pid>/exe before terminating the process and compare the hash.':
            'Recupere o binário de /proc/<pid>/exe antes de encerrar o processo e compare o hash.',
        'Abnormal CPU or memory usage':
            'Uso anormal de CPU ou memória',
        'CPU={cpu}% and memory={memory}% ({rss} MB RSS). Legitimate loads can also cause this.':
            'CPU={cpu}% e memória={memory}% ({rss} MB RSS). Cargas legítimas também podem causar isso.',
        'Compare with the process history, check children/args and monitor the peak duration.':
            'Compare com o histórico do processo, verifique filhos/argumentos e acompanhe a duração do pico.',
        'Active external connections':
            'Conexões externas ativas',
        'The process has {count} active external connection(s): {endpoints}. Legitimate connections are common; the destination must be assessed.':
            'O processo tem {count} conexão(ões) externa(s) ativa(s): {endpoints}. Conexões legítimas são comuns; o destino precisa ser avaliado.',
        'Check the destination with threat intelligence, the parent process and network history.':
            'Verifique o destino com inteligência de ameaças, o processo pai e o histórico de rede.',
        'Setuid/setgid binary running':
            'Binário setuid/setgid em execução',
        '{exe} runs with elevated credentials (mode={mode}). This may be legitimate for system packages, but requires verification.':
            '{exe} executa com credenciais elevadas (modo={mode}). Pode ser legítimo em pacotes do sistema, mas exige verificação.',
        'Confirm the source package, signature and hash; investigate why the binary was executed.':
            'Confirme o pacote de origem, a assinatura e o hash; investigue por que o binário foi executado.',
        'Process started by a download tool':
            'Processo iniciado por ferramenta de download',
        'Process {pid} ({name}) was started by {ppid} ({parent}), a download/execution tool, and the executable is not in standard system directories.':
            'O processo {pid} ({name}) foi iniciado por {ppid} ({parent}), uma ferramenta de download/execução, e o executável não está em diretórios padrão do sistema.',
        'Trace the parent command chain and network; check shell logs and history.':
            'Rastreie a cadeia de comandos do pai e a rede; verifique logs e o histórico do shell.',
        'Process not accessible: {error}':
            'Processo inacessível: {error}',
        'Executable in a world-writable directory':
            'Executável em diretório gravável por todos',
        '{directory} is writable by other users (mode={mode}). An attacker could replace the binary.':
            '{directory} é gravável por outros usuários (modo={mode}). Um atacante poderia substituir o binário.',
        'Check directory permissions, recent files and the executable hash.':
            'Verifique as permissões do diretório, arquivos recentes e o hash do executável.',
        'Executable in a group-writable directory':
            'Executável em diretório gravável por grupo',
        '{directory} is writable by a non-root group (mode={mode}). This is common in user profiles.':
            '{directory} é gravável por um grupo não root (modo={mode}). Isso é comum em perfis de usuário.',
        'Confirm the path is expected for the application; prioritize if there are external connections.':
            'Confirme se o caminho é esperado para o aplicativo; priorize se houver conexões externas.',
        'Investigation not found.':
            'Investigação não encontrada.',
        'The IP address must be a string.':
            'O endereço IP deve ser um texto.',
        'Invalid IP address.':
            'Endereço IP inválido.',
        'Invalid IP address: {value}':
            'Endereço IP inválido: {value}',
        'IPv6 address with a scope identifier is not accepted.':
            'Endereço IPv6 com identificador de escopo não é aceito.',
        "Absolute paths or paths containing '..' are not allowed.":
            "Caminhos absolutos ou contendo '..' não são permitidos.",
        'The path is outside the allowed root.':
            'O caminho está fora da raiz permitida.',
        'Empty signing key: {path}':
            'Chave de assinatura vazia: {path}',
        'The key at {path} is not Ed25519.':
            'A chave em {path} não é Ed25519.',
        'Invalid signing key at {path}: {error}':
            'Chave de assinatura inválida em {path}: {error}',
        'The manifest public key is not Ed25519.':
            'A chave pública do manifesto não é Ed25519.',
        'The signature key_id does not match the manifest public key.':
            'O key_id da assinatura não corresponde à chave pública do manifesto.',
        'The manifest hash does not match the signature.':
            'O hash do manifesto não corresponde à assinatura.',
        'VirusTotal analysis result for the IP.':
            'Resultado da análise do IP na VirusTotal.',
        'AbuseIPDB abuse score for the IP.':
            'Pontuação de abuso do IP na AbuseIPDB.',
        'Unknown intelligence service.':
            'Serviço de inteligência desconhecido.',
        'Set the VirusTotal key in Settings.':
            'Configure a chave da VirusTotal em Configurações.',
        'Set the AbuseIPDB key in Settings.':
            'Configure a chave da AbuseIPDB em Configurações.',
        'Network failure: {error}':
            'Falha de rede: {error}',
        'Invalid response: {error}':
            'Resposta inválida: {error}',
        'No .yar rule found in {path}.':
            'Nenhuma regra .yar encontrada em {path}.',
        'Skipped (larger than {size} bytes): {path}':
            'Ignorado (maior que {size} bytes): {path}',
        'version {version}':
            'versão {version}',
        'Monitoring':
            'Monitoramento',
        'Confirmation':
            'Confirmação',
        'CPU':
            'CPU',
        '%':
            '%',
        'no problems':
            'sem problemas',
        'View manifest':
            'Ver manifesto',
        'Collection failed: {error}':
            'Falha na coleta: {error}',
        'Signed package: {count} artifacts, {size}.\nCollection: {id}\nAnalyst: {analyst}\n{path}':
            'Pacote assinado: {count} artefatos, {size}.\nColeta: {id}\nAnalista: {analyst}\n{path}',
        'Operation cancelled. No result was recorded.':
            'Operação cancelada. Nenhum resultado foi registrado.',
        'Evidence manifest':
            'Manifesto de evidências',
        'Export full evidence package':
            'Exportar pacote de evidências completo',
        'Full package exported: {path}\n{count} files, {verification_count} verifications in history.':
            'Pacote completo exportado: {path}\n{count} arquivos, {verification_count} verificações no histórico.',
        'Verification — collection {id}':
            'Verificação — coleta {id}',
        'No packages collected yet.':
            'Nenhum pacote coletado ainda.',
        'Package intact and signed: {count} artifacts verified.':
            'Pacote íntegro e assinado: {count} artefatos verificados.',
        'Intact by hash, but unsigned (explicit legacy mode).':
            'Íntegro pelo hash, mas não assinado (modo legado explícito).',
        'Missing':
            'Ausentes',
        'Mismatched':
            'Divergentes',
        'Extra files':
            'Arquivos extras',
        'manifest.json differs from the copy registered in the database.':
            'O manifest.json difere da cópia registrada no banco de dados.',
        'Verified at (UTC)':
            'Verificado em (UTC)',
        'SHA-256 manifest':
            'SHA-256 do manifesto',
        'Hash integrity':
            'Integridade dos hashes',
        'Legacy package (unsigned)':
            'Pacote legado (não assinado)',
        'none':
            'nenhum',
        'Packages':
            'Pacotes',
        'Total size':
            'Tamanho total',
        'Verification failed: {error}':
            'Falha na verificação: {error}',
        'Verification completed, but the history could not be recorded: {error}':
            'Verificação concluída, mas o histórico não pôde ser gravado: {error}',
        'Could not read manifest: {error}':
            'Não foi possível ler o manifesto: {error}',
        'ZIP package':
            'Pacote ZIP',
        'All files':
            'Todos os arquivos',
        'Missing:':
            'Ausentes:',
        'Mismatched:':
            'Divergentes:',
        'Extra:':
            'Extras:',
        'Detail:':
            'Detalhe:',
        'Export failed: {error}':
            'Falha ao exportar: {error}',
        'Created':
            'Criado',
        'No baseline. Adjust the scope in the tab next to it and click "Create baseline".':
            'Nenhuma baseline. Ajuste o escopo na aba ao lado e clique em "Criar baseline".',
        'Times':
            'Vezes',
        'PID':
            'PID',
        '{ip}: {msg}':
            '{ip}: {msg}',
        'external':
            'externo',
        'Recommendation:':
            'Recomendação:',
        'YARA rules directory':
            'Diretório de regras YARA',
        'Matches':
            'Ocorrências',
        'Integrity':
            'Integridade',
        'Info':
            'Info',
        'Removed':
            'Removido',
        'Added':
            'Adicionado',
        'Metadata':
            'Metadados',
        'Unverified':
            'Não verificado',
        'Valid':
            'Válido',
        'Intact, unsigned':
            'Íntegro, não assinado',
        'Failed':
            'FALHOU',
        'Not verified':
            'Não verificado',
        'missing':
            'ausentes',
        'mismatched':
            'divergentes',
        'extra':
            'extras',
        'manifest altered':
            'manifesto alterado',
        'invalid signature':
            'assinatura inválida',
        'intact index, unsigned':
            'índice íntegro, não assinado',
        'error':
            'erro',
        'Suspicious':
            'Suspeito',
        'sleeping':
            'dormindo',
        'running':
            'em execução',
        'idle':
            'ocioso',
        'stopped':
            'parado',
        'zombie':
            'zumbi',
        'disk-sleep':
            'espera de disco',
        'tracing-stop':
            'parado (rastreio)',
        'dead':
            'morto',
        'wake-kill':
            'encerrando',
        'waking':
            'acordando',
        'parked':
            'estacionado',
        'locked':
            'bloqueado',
        'waiting':
            'aguardando',
        'process':
            'processo',
        'file':
            'arquivo',
        'network':
            'rede',
        'persistence':
            'persistência',
        'yara':
            'yara',
        'monitor':
            'monitor',
        'process-heuristic':
            'heurística de processo',
        'integrity':
            'integridade',
        'host':
            'host',
        'processes':
            'processos',
        'alerts and notes':
            'alertas e notas',
        'evidence':
            'evidências',
        'manifest':
            'manifesto',
        'signature':
            'assinatura',
        'Listing':
            'Listando',
        'Hashing':
            'Calculando hashes',
        'Verifying':
            'Verificando',
        'Preparing':
            'Preparando',
        'Configuration':
            'Configuração',
        'not installed':
            'não instalado',
        'will be created on first run':
            'será criado no primeiro uso',
        'no write permission':
            'sem permissão de escrita',
        'not a directory':
            'não é um diretório',
        'ok':
            'ok',
        'Count':
            'Quantidade',
        'Location / PID':
            'Local / PID',
        'Metric':
            'Métrica',
        'Value':
            'Valor',
        'available':
            'disponível',
        'Processes / connections':
            'Processos / conexões',
        'Network (tx/rx)':
            'Rede (tx/rx)',
        'Mounts':
            'Pontos de montagem',
        'Device':
            'Dispositivo',
        'Mount':
            'Montagem',
        'Total':
            'Total',
        'Used':
            'Usado',
        'Free':
            'Livre',
        'Timestamp':
            'Data/hora',
        'RAM %':
            'RAM %',
        'Disk %':
            'Disco %',
        'Tx bytes':
            'Bytes enviados',
        'Rx bytes':
            'Bytes recebidos',
        'All data was collected from the running system at report generation time, without invented data or placeholders.':
            'Todos os dados foram coletados do sistema em execução no momento da geração do relatório, sem dados inventados ou de preenchimento.',
        'Process and persistence heuristics produce investigation leads with the observed evidence; they are not a malware verdict.':
            'As heurísticas de processos e persistência geram pistas de investigação com as evidências observadas; não são um veredito de malware.',
        'File integrity depends on a previous baseline; this report lists {count} registered baseline(s) without running a new verification.':
            'A integridade de arquivos depende de uma baseline anterior; este relatório lista {count} baseline(s) registrada(s) sem executar nova verificação.',
        "External threat-intelligence lookups only occur with the analyst's explicit authorization and send only the selected IP.":
            'Consultas externas de inteligência de ameaças só ocorrem com autorização explícita do analista e enviam apenas o IP selecionado.',
        "Database records (notes, alerts, metrics) use UTC; the generation timestamp uses the host's local zone. Denied file-system accesses can limit collection.":
            'Os registros do banco (notas, alertas, métricas) usam UTC; a data de geração usa o fuso local do host. Acessos negados ao sistema de arquivos podem limitar a coleta.',
        'report generated for defensive investigation and evidence preservation.':
            'relatório gerado para investigação defensiva e preservação de evidências.',
        'Keep this file and its metadata in a controlled-access location.':
            'Guarde este arquivo e seus metadados em um local de acesso controlado.',
        'saving record':
            'gravando registro',
    }
}

_state = {"language": DEFAULT_LANGUAGE}


def language() -> str:
    return _state["language"]


def set_language(value: str | None) -> str:
    chosen = (value or DEFAULT_LANGUAGE).strip()
    _state["language"] = chosen if chosen in LANGUAGES else DEFAULT_LANGUAGE
    return _state["language"]


def t(text: str, **kwargs: Any) -> str:
    """Translate *text* for the current language, formatting ``{placeholders}`."""

    if not isinstance(text, str):
        return str(text)
    translated = _TRANSLATIONS.get(_state["language"], {}).get(text, text)
    return translated.format(**kwargs) if kwargs else translated


def catalog(language: str | None = None) -> dict[str, str]:
    """Return the English → language catalog for report rendering."""

    return _TRANSLATIONS.get(language or _state["language"], {})