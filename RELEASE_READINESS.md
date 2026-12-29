# LinuxRedline 1.2.0 Beta — Release Readiness

> Documento de auditoria e plano. Atualizado durante a preparação da release.
> Status final de testes e pacotes deve ser conferido na seção **Resultados da validação**.

## 1. Escopo e baseline

- Projeto: LinuxRedline, plataforma Linux de DFIR/IR (forense digital e resposta a incidentes).
- Baseline de trabalho: branch `feature/release-1.2.0`, criada a partir do repositório
  inicial. O checkpoint de partida é `checkpoint: LinuxRedline baseline before release
  preparation`.
- O repositório já continha, do trabalho anterior, a base de coleta somente leitura,
  manifesto SHA-256, assinatura Ed25519, identificador de coleta UTC, histórico de
  verificações, exportação ZIP e as páginas da interface PySide6.
- A release 1.2.0 Beta deve preservar essas funcionalidades e não reescrever a arquitetura.

## 2. Arquitetura auditada

- `linuxredline/app.py`: ponto de entrada, CLI e inicialização da interface.
- `linuxredline/config.py`: configuração JSON persistente em `$XDG_DATA_HOME`, com
  permissão `0600` ao salvar.
- `linuxredline/core/db.py`: SQLite/WAL, investigações, alertas com deduplicação,
  baselines de integridade, coleções de evidência e verificações.
- `linuxredline/core/processes.py`: leitura de `/proc`, coleta de processos, hashes
  SHA-256 e metadados.
- `linuxredline/core/network.py`: conexões TCP/UDP via `/proc/net` e resolução de
  processos/usuários.
- `linuxredline/core/monitor.py`: motor de monitoramento com amostragem, heurísticas
  e eventos.
- `linuxredline/core/persistence.py`: inventário de systemd, cron, shells, SSH e
  autostart.
- `linuxredline/core/integrity.py`: baselines e verificação de conteúdo/metadados.
- `linuxredline/core/yara_scan.py`: compilação de regras YARA e varredura de arquivos
  e executáveis.
- `linuxredline/core/threatintel.py`: opcional consulta a VirusTotal/AbuseIPDB apenas
  para IPs, após autorização explícita.
- `linuxredline/core/evidence.py`: coleta assinada, verificação e histórico.
- `linuxredline/core/export.py`: pacote ZIP com evidências, histórico, manifesto de
  exportação e SHA-256SUMS.
- `linuxredline/core/signing.py`: Ed25519, geração/carregamento de chave, assinatura e
  verificação.
- `linuxredline/ui/`: PySide6, páginas por função, `Task` (QThread) para trabalho em
  background, notificações em toast e detalhes.
- `tests/`: testes de núcleo, proveniência de evidência e interface.

## 3. Funcionalidade existente

- Coleta somente leitura de sistema, processos, rede, persistência, alertas/notas e
  resumo de integridade.
- Manifesto com `schema_version 2.0`, `collection_id` UUIDv4, `analyst`, horários UTC,
  versão, host e lista de arquivos com SHA-256/tamanho.
- Assinatura Ed25519 opcional (padrão para novas coletas) com chave privada local
  `0600` e chave pública embutida no manifesto.
- Verificação de integridade de hashes, detecção de arquivos faltantes/extra/alterados
  e verificação separada de assinatura.
- Histórico de verificações em SQLite (`evidence_verifications`), incluindo falhas.
- Exportação ZIP com artefatos originais, histórico, manifesto de exportação e
  `SHA256SUMS.txt`.
- CLI para coleta/verificação/exportação e interface gráfica.
- Testes existentes de alertas, integridade, persistência, YARA, monitoramento,
  evidência, migração legada e fluxo de UI.

## 4. Problemas e riscos identificados

| # | Problema | Impacto | Severidade |
|---|---|---|---|
| 1 | `threatintel` não valida IP com `ipaddress`; a URL é montada com o valor recebido. | Requisição malformada/leak de entrada não validada; risco de injeção de path/query. | Alto |
| 2 | Nenhum workflow de CI/packaging. | Falhas de instalação/compilação/testes podem chegar à release. | Alto |
| 3 | Sem AppImage/.deb reprodutíveis. | Distribuição limitada a `pip install`. | Médio |
| 4 | Sem onboarding de primeiro uso. | Usuário pode configurar errado e não saber opcionais. | Médio |
| 5 | Sem preferências/deduplicação de notificações. | Ruído excessivo e sem controle do usuário. | Médio |
| 6 | Sem modo de demonstração separado. | Risco de misturar dados simulados com investigações reais. | Médio |
| 7 | Cancelamento explícito ausente em várias tarefas; alguns `Task` só param ao terminar. | UX ruim em operações longas; possível coleta parcial registrada. | Alto |
| 8 | `investigations` não tem ID público UUID; manifests usam apenas `investigation_id` interno. | Rastreabilidade externa fraca. | Médio |
| 9 | Pacotes legados não assinados falham por padrão; não há status explícito de “índice íntegro, não autenticado”. | Pode ser lido como invalidação silenciosa de evidência antiga. | Médio |
| 10 | Documentação incompleta: sem CHANGELOG, LICENSE, CONTRIBUTING, SECURITY, INSTALLATION. | Risco legal/operacional e curva de adoção. | Médio |
| 11 | Versão `1.2.0` sem marcador Beta e sem changelog. | Ambiguidade de estabilidade. | Baixo |
| 12 | Sem testes automatizados para IP validation, notificações, onboarding, demo e cancelamento. | Regressões não capturadas. | Médio |
| 13 | Temp/arquivos e permissões dependem de contexto; não há utilitário central para caminhos seguros. | Risco de escrita indevida e symlinks. | Médio |
| 14 | Sem screenshots/regras de licença claras. | README incompleto para distribuição pública. | Baixo |

Observações de segurança já atendidas: config salva com `0600`, diretórios com `0700`,
chave privada `0600`, caminhos de pacote validados contra escape/symlink, sem shell
interativo na coleta e sem exposição de chaves em relatórios/manifestos (as chaves de
API ficam apenas em `config.json`, que é ignorado pelo Git).

## 5. Plano de implementação e status

| Fase | Entrega | Status |
|---|---|---|
| 0 | Inspeção Git, branch, checkpoint, auditoria e `RELEASE_READINESS.md` | Em andamento |
| 1 | Testes ampliados (IP, monitor, rede, YARA, persistência, SHA-256, evidência, SQLite, config, threat intel mockado, relatórios, erros/permissões) + CI de testes | Pendente |
| 2 | Endurecimento: validação de IP, caminhos/symlinks, redução de segredos em erros, temp/permissões | Pendente |
| 3 | Evidência: ID público de investigação, metadados completos, status explícito para pacotes legados | Pendente |
| 4 | Cancelamento cooperativo e progresso em YARA, integridade, persistência e coleta | Concluído — cancelamento nas 5 etapas e progresso nas 4; testes em `tests/test_cancellation.py` e `tests/test_progress.py` |
| 5 | Onboarding de primeiro uso e sistema de notificações com preferências/deduplicação | Pendente |
| 6 | Modo de demonstração isolado e claramente rotulado | Pendente |
| 7 | Empacotamento (deb/AppImage/script), GitHub Actions, docs, versão Beta | Pendente |
| 8 | Validação final, relatório, commits e rollback | Pendente |

## 6. Integridade de evidência (modelo)

- **Hash**: garante que o arquivo na mão corresponde ao registro do manifesto.
- **Assinatura**: garante que o manifesto foi produzido pela chave privada correspondente
  e não foi alterado depois da coleta.
- Os dois são verificados separadamente; um hash válido **não** autentica o manifesto.
- Pacotes legados sem `manifest.sig.json` devem ser classificados como
  `signature_ok: null` / `legacy: true`, com integridade de hashes separada, sem
  apresentá-los como autenticados.
- Nova coleta usa `schema_version 2.0`, `collection_id` UUIDv4, `analyst`, UTC e
  metadados de investigação/host. Pacotes antigos continuam legíveis e verificáveis
  quando exigido explicitamente ou quando o verificador reconhece o schema antigo.

## 7. Estratégia de testes

- Testes rápidos e determinísticos em `tmp_path`; sem acesso a APIs externas.
- VirusTotal/AbuseIPDB mockados no nível HTTP/urllib.
- Nenhum teste altera arquivos do usuário ou o sistema operacional; limpeza só em
  diretórios temporários.
- Cobertura adicionada para validação de IP, caminhos/symlinks, SQLite/migração,
  configuração, relatórios, erros de permissão, cancelamento e exportação.
- Progresso `(fase, atual, total)` emitido por YARA, integridade, persistência e
  coleta, com barra de progresso nas páginas; cancelamento verificado no meio de
  uma varredura, com limpeza de saídas parciais.
- CI matrix (Python 3.12/3.13), instalação de dependências sistêmicas, `compileall`,
  pytest com relatório JUnit e job de pacote condicionado aos testes.

## 8. Distribuição

- `.deb` para Debian/Ubuntu, com dependências sistêmicas e entrada `linuxredline`.
- AppImage reproduzível via script, assumindo ferramentas instaladas; não se afirma
  compatibilidade universal sem teste em matriz.
- `pyproject.toml` com versão Beta, entry point, dependências e extras `[test]`.
- Documentação separa dependências Python e sistêmicas, instalação e desinstalação.

## 9. Limitações e não-alcances declarados

- Não há claims de certificação, compliance ou garantia jurídica.
- YARA depende de regras fornecidas pelo usuário; o pacote não inclui regras proprietárias.
- Threat intelligence é opcional e exige autorização/chave; consultas só para IP.
- Modo demonstração usa dados sintéticos em banco/pasta separados e nunca substitui
  investigações reais.
- AppImage/builds podem exigir ferramentas específicas do host; validação limitada será
  documentada quando não puder ser executada.
- Testes manuais em hardware diverso (Arquitetura, Wayland, kernel) podem permanecer
  como limitação declarada.

## 10. Gate de release

- [x] Auditoria e checkpoint Git.
- [ ] Suíte completa verde em Python 3.12/3.13.
- [ ] Validação de IP e caminhos com testes.
- [ ] Evidência legada preservada e status explícito.
- [x] Cancelamento testado em ao menos uma tarefa longa (YARA cancelado no meio da varredura; coleta cancelada com limpeza do pacote parcial).
- [ ] Onboarding e notificações com testes de lógica.
- [ ] Demo isolada com testes.
- [ ] `compileall`, GUI offscreen, coleta/verificação/exportação.
- [ ] `.deb` construído e inspecionado (AppImage quando ferramenta disponível).
- [ ] Docs e versão Beta consistentes.
- [ ] Relatório final e instruções de rollback.