# Changelog

## 1.2.0 Beta (em preparação)

### Corrigido
- Troca de idioma: textos sem tradução, textos fixos em um único idioma no núcleo e no
  relatório HTML, e botões padrão do Qt (Sim/Não/Cancelar/Fechar) agora seguem o idioma.
- "Restaurar padrões" não voltava a interface para o inglês.
- Trocar de idioma encerrava o monitor ao vivo e apagava a lista de relatórios e o contador de alertas.
- Detalhes de um processo com porta em escuta falhavam (`tuple index out of range`).
- Assistente de primeira execução quebrava ao abrir; histórico de notificações quebrava ao mostrar detalhes.
- Cancelar não interrompia a exportação de evidências.
- O log era gravado no diretório atual; agora vai para o diretório de dados.
- A saída JSON de `verify-evidence`/`export-evidence` vinha misturada com o log.
- Erro de ambiente tentava abrir uma janela antes de existir a aplicação Qt.
- A verificação de ambiente procurava `ip`/`netstat` e ignorava os diretórios configurados.

### Adicionado
- Assistente exibido na primeira execução; idioma inicial segue o do sistema.
- Histórico de notificações na Visão geral e avisos para eventos suspeitos do monitor.
- Testes que exigem tradução para todo texto novo.

### Observação
- Alertas e eventos já registrados permanecem no idioma em que foram criados.
