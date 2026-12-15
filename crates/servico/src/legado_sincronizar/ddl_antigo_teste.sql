CREATE TABLE `conversas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`agente` text DEFAULT 'claude' NOT NULL,
	`sessao` text,
	`titulo` text DEFAULT '' NOT NULL,
	`area` text DEFAULT '' NOT NULL,
	`resumo` text DEFAULT '' NOT NULL,
	`situacao` text DEFAULT '' NOT NULL,
	`estado` text DEFAULT 'ativa' NOT NULL,
	`orquestrada` integer DEFAULT false NOT NULL,
	`aberta` integer DEFAULT false NOT NULL,
	`ultima_atividade` integer,
	`contexto_tokens` integer,
	`ultimas` text DEFAULT '[]' NOT NULL,
	`ultima_resposta` text DEFAULT '' NOT NULL,
	`item_origem` integer,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, `situacao_em` integer, `cwd` text DEFAULT '' NOT NULL, `inicio` text DEFAULT '' NOT NULL, `espera` text DEFAULT '' NOT NULL, `pessoa_em` integer, `parou_em` integer, `pede` text DEFAULT '' NOT NULL, `visto_em` integer, `situacao_de` text DEFAULT '' NOT NULL, `pede_subir` text DEFAULT '' NOT NULL, `declarar_em` integer, `limite` text DEFAULT '' NOT NULL, `rodando` integer DEFAULT 0 NOT NULL, `rodando_desde` integer, `area_ratoeira` text DEFAULT '' NOT NULL, `funcionario_id` integer, `startup_id` integer, `branch` text DEFAULT '' NOT NULL, `worktree_path` text DEFAULT '' NOT NULL, `epoca_prompt` integer DEFAULT 1 NOT NULL, `ultimo_checkpoint` text DEFAULT '' NOT NULL, `modelo_atual` text DEFAULT '' NOT NULL, `mae_id` integer, `sessoes_antes` text DEFAULT '[]' NOT NULL, `vistas` text DEFAULT '' NOT NULL, `vistas_desde` integer, `resumo_em` integer, `sem_resumo_em` integer, `escopo` text DEFAULT '' NOT NULL, `espera_opcoes` text DEFAULT '[]' NOT NULL);
CREATE TABLE `itens` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`texto` text NOT NULL,
	`estado` text DEFAULT 'pendente' NOT NULL,
	`destino` text,
	`conversa_id` integer,
	`area` text DEFAULT '' NOT NULL,
	`motivo` text DEFAULT '' NOT NULL,
	`quem` text DEFAULT '' NOT NULL,
	`modelo` text DEFAULT '' NOT NULL,
	`esforco` text DEFAULT '' NOT NULL,
	`erro` text DEFAULT '' NOT NULL,
	`duracao_ms` integer,
	`criado_em` integer NOT NULL,
	`decidido_em` integer,
	`entregue_em` integer
, `modelo_tarefa` text DEFAULT '' NOT NULL, `esforco_tarefa` text DEFAULT '' NOT NULL, `anexos` text DEFAULT '[]' NOT NULL, `area_ratoeira` text DEFAULT '' NOT NULL, `funcionario_id` integer, `startup_id` integer, `especialidade` text DEFAULT '' NOT NULL, `origem` text DEFAULT 'manual' NOT NULL, `autoridade` text DEFAULT '' NOT NULL);
CREATE TABLE `entregas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer NOT NULL,
	`produto` text NOT NULL,
	`repo` text NOT NULL,
	`branch` text NOT NULL,
	`sha` text NOT NULL,
	`muda` text NOT NULL,
	`alvo` text DEFAULT '' NOT NULL,
	`testes` text DEFAULT '' NOT NULL,
	`migracao` text DEFAULT '' NOT NULL,
	`estado` text DEFAULT 'pronta' NOT NULL,
	`estado_de` text DEFAULT 'agente' NOT NULL,
	`resultado` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL,
	`aprovada_em` integer,
	`mandada_em` integer,
	`fim_em` integer
, `lote` integer, `auto_sha` text DEFAULT '' NOT NULL, `revisao_estado` text DEFAULT '' NOT NULL, `revisao_resumo` text DEFAULT '' NOT NULL, `revisor_id` integer, `sobe` text DEFAULT '' NOT NULL, `aprovada_via` text DEFAULT '' NOT NULL, `risco` text DEFAULT '' NOT NULL, `revisao_base` text DEFAULT '' NOT NULL, `revisao_achados` text DEFAULT '[]' NOT NULL, `migracao_classe` text DEFAULT '' NOT NULL, `migracao_motivos` text DEFAULT '[]' NOT NULL);
CREATE TABLE `trocas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`tipo` text DEFAULT 'consulta' NOT NULL,
	`origem_conversa_id` integer,
	`origem_funcionario_id` integer,
	`destino_funcionario_id` integer NOT NULL,
	`destino_conversa_id` integer,
	`entrega_id` integer,
	`rodada` integer DEFAULT 1 NOT NULL,
	`cadeia` text DEFAULT '[]' NOT NULL,
	`assunto` text DEFAULT '' NOT NULL,
	`mensagem` text NOT NULL,
	`estado` text DEFAULT 'aberta' NOT NULL,
	`parecer` text DEFAULT '' NOT NULL,
	`resposta` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL,
	`fim_em` integer
, `fila_dados` text DEFAULT '' NOT NULL);
CREATE TABLE `duvidas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer NOT NULL,
	`pergunta` text NOT NULL,
	`opcoes` text DEFAULT '[]' NOT NULL,
	`estado` text DEFAULT 'aberta' NOT NULL,
	`resposta` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`respondida_em` integer,
	`entregue_em` integer
, `origem` text DEFAULT '' NOT NULL, `chave` text DEFAULT '' NOT NULL, `titulo` text DEFAULT '' NOT NULL, `contexto` text DEFAULT '' NOT NULL, `area_ratoeira` text DEFAULT '' NOT NULL, `item_id` integer, `motivo` text DEFAULT '' NOT NULL, `mandando_em` integer, `anexos` text DEFAULT '[]' NOT NULL, `resposta_via` text DEFAULT '' NOT NULL, `modo` text DEFAULT '' NOT NULL, `livre` text DEFAULT '' NOT NULL, `dados` text DEFAULT '{}' NOT NULL, `resultado` text DEFAULT '' NOT NULL);
CREATE TABLE `agendados` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer,
	`texto` text NOT NULL,
	`quando` integer NOT NULL,
	`repetir` integer DEFAULT 0 NOT NULL,
	`origem` text DEFAULT 'pessoa' NOT NULL,
	`estado` text DEFAULT 'agendado' NOT NULL,
	`area_ratoeira` text DEFAULT '' NOT NULL,
	`vezes` integer DEFAULT 0 NOT NULL,
	`ultimo_em` integer,
	`item_id` integer,
	`cancelado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, funcionario_id INTEGER, `evento` text DEFAULT '' NOT NULL, `evento_filtro` text DEFAULT '{}' NOT NULL, `evento_sempre` integer DEFAULT true NOT NULL, `evento_espera_min` integer DEFAULT 0 NOT NULL, `evento_dados` text DEFAULT '' NOT NULL, `evento_pulados` integer DEFAULT 0 NOT NULL, `dias_semana` text DEFAULT '' NOT NULL, `modelo_tarefa` text DEFAULT '' NOT NULL, `esforco_tarefa` text DEFAULT '' NOT NULL);
CREATE TABLE `retomadas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`item_id` integer NOT NULL,
	`conversa_id` integer NOT NULL,
	`motivo` text DEFAULT 'sem_sinal' NOT NULL,
	`estado` text DEFAULT 'retomada' NOT NULL,
	`tentativas` integer DEFAULT 0 NOT NULL,
	`max_tentativas` integer DEFAULT 2 NOT NULL,
	`ultimo_erro` text DEFAULT '' NOT NULL,
	`ultima_tentativa_em` integer,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

-- Fatias 2 e 3: o DDL real das tabelas do antigo (snapshot de 14/12/2026).
CREATE TABLE `startups` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`descricao` text DEFAULT '' NOT NULL,
	`area_ratoeira` text DEFAULT '' NOT NULL,
	`cwd_padrao` text DEFAULT '' NOT NULL,
	`repos` text DEFAULT '[]' NOT NULL,
	`cor` text DEFAULT '#3b82f6' NOT NULL,
	`regras` text DEFAULT '' NOT NULL,
	`subida_auto` text DEFAULT '' NOT NULL,
	`ativa` integer DEFAULT 1 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `setores` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`startup_id` integer,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`cor` text DEFAULT '#6366f1' NOT NULL,
	`icone` text DEFAULT 'layers' NOT NULL,
	`descricao` text DEFAULT '' NOT NULL,
	`ativo` integer DEFAULT 1 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `funcionarios` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`cargo` text DEFAULT '' NOT NULL,
	`startup_id` integer,
	`setor_id` integer,
	`papel` text DEFAULT 'executor' NOT NULL,
	`especialidade` text DEFAULT 'geral' NOT NULL,
	`modo_modelo` text DEFAULT 'benchmark' NOT NULL,
	`harness` text DEFAULT 'claude' NOT NULL,
	`modelo` text DEFAULT 'opus' NOT NULL,
	`esforco` text DEFAULT 'medium' NOT NULL,
	`conta` text DEFAULT '' NOT NULL,
	`fallback_harness` text DEFAULT '' NOT NULL,
	`fallback_modelo` text DEFAULT '' NOT NULL,
	`cwd_padrao` text DEFAULT '' NOT NULL,
	`usar_worktree` integer DEFAULT 0 NOT NULL,
	`nivel_aprovacao` text DEFAULT 'arriscado' NOT NULL,
	`revisor_id` integer,
	`instrucoes` text DEFAULT '' NOT NULL,
	`skills` text DEFAULT '[]' NOT NULL,
	`conversa_padrao_id` integer,
	`ativo` integer DEFAULT 1 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, aparencia TEXT NOT NULL DEFAULT '', `escopo_escrita` text DEFAULT '[]' NOT NULL);

CREATE TABLE `lotes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`produto` text NOT NULL,
	`sessao` text,
	`criado_em` integer NOT NULL,
	`mandado_em` integer
, `aprovado_via` text DEFAULT '' NOT NULL, `entregas_originais` text DEFAULT '[]' NOT NULL, `etapa` text DEFAULT '' NOT NULL, `etapa_em` integer, `etapa_detalhe` text DEFAULT '' NOT NULL);

CREATE TABLE `memorias` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`escopo` text DEFAULT 'global' NOT NULL,
	`escopo_id` text DEFAULT '' NOT NULL,
	`tipo` text DEFAULT 'fato' NOT NULL,
	`titulo` text NOT NULL,
	`conteudo` text NOT NULL,
	`confianca` text DEFAULT 'aprendida' NOT NULL,
	`estado` text DEFAULT 'ativa' NOT NULL,
	`conflita_com` integer,
	`fonte_conversa_id` integer,
	`quote_humano` text DEFAULT '' NOT NULL,
	`usos` integer DEFAULT 0 NOT NULL,
	`acertos` integer DEFAULT 0 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `rotinas_execucoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`rotina_id` integer NOT NULL,
	`email` text NOT NULL,
	`chave` text NOT NULL,
	`origem` text DEFAULT 'cron' NOT NULL,
	`estado` text DEFAULT 'rodando' NOT NULL,
	`codigo` integer,
	`inicio` integer NOT NULL,
	`fim` integer,
	`duracao_ms` integer,
	`conversa_id` integer,
	`item_id` integer,
	`cauda_log` text DEFAULT '' NOT NULL
, `gatilho` text DEFAULT '' NOT NULL, `autoridade` text DEFAULT '' NOT NULL);

CREATE TABLE empresa_config (
  chave TEXT PRIMARY KEY,
  valor TEXT NOT NULL,
  atualizado_em INTEGER NOT NULL
);

CREATE TABLE `benchmarks` (
	`especialidade` text PRIMARY KEY NOT NULL,
	`fonte` text DEFAULT 'artificial_analysis' NOT NULL,
	`ranking` text DEFAULT '[]' NOT NULL,
	`proposta` text DEFAULT '' NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `wiki_projetos` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`descricao` text DEFAULT '' NOT NULL,
	`template` text DEFAULT 'geral' NOT NULL,
	`idioma` text DEFAULT 'pt-BR' NOT NULL,
	`funcionario_slug` text DEFAULT 'pesquisador' NOT NULL,
	`auto_ingerir` integer DEFAULT 0 NOT NULL,
	`total_fontes` integer DEFAULT 0 NOT NULL,
	`total_paginas` integer DEFAULT 0 NOT NULL,
	`total_revisoes_abertas` integer DEFAULT 0 NOT NULL,
	`criado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `wiki_fontes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`projeto_id` integer NOT NULL,
	`caminho` text NOT NULL,
	`titulo` text NOT NULL,
	`origem` text DEFAULT 'texto' NOT NULL,
	`url_origem` text DEFAULT '' NOT NULL,
	`mime` text DEFAULT 'text/markdown' NOT NULL,
	`tamanho` integer DEFAULT 0 NOT NULL,
	`sha256` text DEFAULT '' NOT NULL,
	`estado` text DEFAULT 'pendente' NOT NULL,
	`ultimo_erro` text DEFAULT '' NOT NULL,
	`item_caixa_id` integer,
	`conversa_id` integer,
	`ingerida_em` integer,
	`criado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `wiki_paginas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`projeto_id` integer NOT NULL,
	`caminho` text NOT NULL,
	`slug` text NOT NULL,
	`titulo` text NOT NULL,
	`tipo` text DEFAULT 'page' NOT NULL,
	`resumo` text DEFAULT '' NOT NULL,
	`tags_json` text DEFAULT '[]' NOT NULL,
	`fontes_json` text DEFAULT '[]' NOT NULL,
	`links_json` text DEFAULT '[]' NOT NULL,
	`aliases_json` text DEFAULT '[]' NOT NULL,
	`conteudo` text DEFAULT '' NOT NULL,
	`sha256` text DEFAULT '' NOT NULL,
	`palavras` integer DEFAULT 0 NOT NULL,
	`atualizado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `wiki_revisoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`projeto_id` integer NOT NULL,
	`tipo` text DEFAULT 'lacuna' NOT NULL,
	`titulo` text NOT NULL,
	`detalhe` text DEFAULT '' NOT NULL,
	`acao_sugerida` text DEFAULT 'atualizar' NOT NULL,
	`paginas_json` text DEFAULT '[]' NOT NULL,
	`consultas_json` text DEFAULT '[]' NOT NULL,
	`estado` text DEFAULT 'aberta' NOT NULL,
	`resolucao` text DEFAULT '' NOT NULL,
	`origem` text DEFAULT 'agente' NOT NULL,
	`criado_em` integer NOT NULL,
	`resolvido_em` integer,
	`resolvido_por` text DEFAULT '' NOT NULL
);

CREATE TABLE `wiki_ingestoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`projeto_id` integer NOT NULL,
	`fonte_id` integer NOT NULL,
	`caminho_fonte` text NOT NULL,
	`sha256` text DEFAULT '' NOT NULL,
	`modo` text DEFAULT 'agente' NOT NULL,
	`estado` text DEFAULT 'na_fila' NOT NULL,
	`tentativas` integer DEFAULT 0 NOT NULL,
	`item_caixa_id` integer,
	`funcionario_slug` text DEFAULT '' NOT NULL,
	`analise_resumo` text DEFAULT '' NOT NULL,
	`paginas_geradas_json` text DEFAULT '[]' NOT NULL,
	`erro` text DEFAULT '' NOT NULL,
	`criado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`iniciado_em` integer,
	`fim_em` integer
);

CREATE TABLE `drive_arquivos` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`caminho` text NOT NULL,
	`versao` integer DEFAULT 0 NOT NULL,
	`tamanho` integer DEFAULT 0 NOT NULL,
	`sha` text DEFAULT '' NOT NULL,
	`tipo` text DEFAULT '' NOT NULL,
	`mtime_ms` integer DEFAULT 0 NOT NULL,
	`apagado_em` integer DEFAULT 0 NOT NULL,
	`criado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `drive_versoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`arquivo_id` integer NOT NULL,
	`n` integer NOT NULL,
	`sha` text NOT NULL,
	`tamanho` integer NOT NULL,
	`via` text DEFAULT 'tela' NOT NULL,
	`autor` text DEFAULT '' NOT NULL,
	`funcionario_id` integer,
	`conversa_id` integer,
	`nota` text DEFAULT '' NOT NULL,
	`restaurada_de` integer,
	`guardada` integer DEFAULT true NOT NULL,
	`criado_em` integer NOT NULL
);

CREATE TABLE `envios` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer NOT NULL,
	`tipo` text NOT NULL,
	`ref` integer NOT NULL,
	`marca` text NOT NULL,
	`agente` text NOT NULL,
	`sessao` text NOT NULL,
	`cwd` text DEFAULT '' NOT NULL,
	`texto` text NOT NULL,
	`mandado_em` integer NOT NULL,
	`estado` text DEFAULT 'a_conferir' NOT NULL,
	`tentativas` integer DEFAULT 1 NOT NULL,
	`conferido_em` integer,
	`motivo` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL
, `como_pessoa` integer DEFAULT false NOT NULL, `na_fila_em` integer);

CREATE TABLE `eventos` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`nome` text NOT NULL,
	`dados` text DEFAULT '{}' NOT NULL,
	`origem` text DEFAULT 'app' NOT NULL,
	`conversa_id` integer,
	`disparos` integer DEFAULT 0 NOT NULL,
	`em` integer NOT NULL
);

CREATE TABLE `registro` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`via` text NOT NULL,
	`acao` text NOT NULL,
	`alvo` text DEFAULT '' NOT NULL,
	`detalhe` text DEFAULT '' NOT NULL,
	`em` integer NOT NULL
);

CREATE TABLE "desktop_nos" (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`so` text DEFAULT '' NOT NULL,
	`arquitetura` text DEFAULT '' NOT NULL,
	`versao` text DEFAULT '' NOT NULL,
	`token_hash` text NOT NULL,
	`token_dica` text DEFAULT '' NOT NULL,
	`capacidades` text DEFAULT '{}' NOT NULL,
	`estado` text DEFAULT 'ativo' NOT NULL,
	`total_execucoes` integer DEFAULT 0 NOT NULL,
	`total_erros` integer DEFAULT 0 NOT NULL,
	`ultimo_visto_em` integer,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL,
	`auth_sync` integer DEFAULT false NOT NULL,
	`auth_sync_em` integer,
	`auth_resumo` text DEFAULT '{}' NOT NULL,
	`sync_config` text DEFAULT '{}' NOT NULL,
	`sync_estado_pc` text DEFAULT '{}' NOT NULL,
	`sync_estado_vps` text DEFAULT '{}' NOT NULL,
	`sync_ultimo_em` integer,
	`sync_historico` text DEFAULT '[]' NOT NULL,
	`pub_pc` text DEFAULT '' NOT NULL,
	`token_criado_em` integer,
	`token_expira_em` integer,
	`token_anterior_hash` text DEFAULT '' NOT NULL,
	`token_anterior_ate` integer,
	`auth_consentido_em` integer
);

CREATE TABLE `desktop_tarefas` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`no_id` integer NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer,
	`tarefa_so_id` text DEFAULT '' NOT NULL,
	`titulo` text NOT NULL,
	`pedido` text NOT NULL,
	`modelo_local` text DEFAULT '' NOT NULL,
	`cwd` text DEFAULT '' NOT NULL,
	`estado` text DEFAULT 'pendente' NOT NULL,
	`progresso` text DEFAULT '' NOT NULL,
	`resultado` text DEFAULT '' NOT NULL,
	`erro` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`iniciado_em` integer,
	`fim_em` integer
, `funcionario_id` integer, `funcionario_slug` text DEFAULT '' NOT NULL, `esforco` text DEFAULT '' NOT NULL, `contexto_json` text DEFAULT '' NOT NULL, `sessao_local_id` integer);

CREATE TABLE `desktop_sessoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`no_id` integer NOT NULL,
	`email` text NOT NULL,
	`sessao_local_id` integer NOT NULL,
	`remoto_tarefa_id` integer,
	`titulo` text NOT NULL,
	`motor` text DEFAULT 'local' NOT NULL,
	`modelo` text DEFAULT '' NOT NULL,
	`esforco` text DEFAULT '' NOT NULL,
	`funcionario_slug` text DEFAULT '' NOT NULL,
	`conta_usada` text DEFAULT '' NOT NULL,
	`cwd` text DEFAULT '' NOT NULL,
	`situacao` text DEFAULT 'trabalhando' NOT NULL,
	`resumo` text DEFAULT '' NOT NULL,
	`total_mensagens` integer DEFAULT 0 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL,
	`sincronizado_em` integer NOT NULL
);

CREATE TABLE `desktop_sessao_mensagens` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`sessao_id` integer NOT NULL,
	`no_id` integer NOT NULL,
	`email` text NOT NULL,
	`msg_local_id` integer NOT NULL,
	`papel` text NOT NULL,
	`conteudo` text NOT NULL,
	`criado_em` integer NOT NULL
);

CREATE TABLE `chrome_sessoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`versao` text DEFAULT '' NOT NULL,
	`navegador` text DEFAULT '' NOT NULL,
	`token_hash` text NOT NULL,
	`token_dica` text DEFAULT '' NOT NULL,
	`modo` text DEFAULT 'todas' NOT NULL,
	`estado` text DEFAULT 'ativo' NOT NULL,
	`abas_total` integer DEFAULT 0 NOT NULL,
	`aba_ativa_titulo` text DEFAULT '' NOT NULL,
	`aba_ativa_url` text DEFAULT '' NOT NULL,
	`ajuda_motivo` text,
	`ajuda_conversa_id` integer,
	`ajuda_tab_id` integer,
	`ajuda_em` integer,
	`total_acoes` integer DEFAULT 0 NOT NULL,
	`total_erros` integer DEFAULT 0 NOT NULL,
	`ultimo_visto_em` integer,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE `chrome_comandos` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`sessao_id` integer NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer,
	`autor` text DEFAULT '' NOT NULL,
	`acao` text NOT NULL,
	`parametros` text DEFAULT '{}' NOT NULL,
	`estado` text DEFAULT 'pendente' NOT NULL,
	`resumo` text DEFAULT '' NOT NULL,
	`erro` text DEFAULT '' NOT NULL,
	`duracao_ms` integer,
	`criado_em` integer NOT NULL,
	`fim_em` integer
);

CREATE TABLE `rotinas_so` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`descricao` text DEFAULT '' NOT NULL,
	`grupo` text DEFAULT '' NOT NULL,
	`modo` text DEFAULT 'script' NOT NULL,
	`cron` text NOT NULL,
	`fuso` text DEFAULT 'UTC' NOT NULL,
	`ligada` integer DEFAULT true NOT NULL,
	`teto_min` integer DEFAULT 30 NOT NULL,
	`cwd` text DEFAULT '' NOT NULL,
	`comando` text DEFAULT '' NOT NULL,
	`gate_cmd` text DEFAULT '' NOT NULL,
	`prompt` text DEFAULT '' NOT NULL,
	`funcionario_id` integer,
	`conversa_id` integer,
	`item_id` integer,
	`area_ratoeira` text DEFAULT '' NOT NULL,
	`proxima_em` integer,
	`rodando_desde` integer,
	`execucao_atual` text DEFAULT '' NOT NULL,
	`ultimo_inicio` integer,
	`ultimo_fim` integer,
	`ultimo_estado` text DEFAULT '' NOT NULL,
	`ultimo_codigo` integer,
	`ultimo_resumo` text DEFAULT '' NOT NULL,
	`falhas_seguidas` integer DEFAULT 0 NOT NULL,
	`alarme_ativo` integer DEFAULT false NOT NULL,
	`total_execucoes` integer DEFAULT 0 NOT NULL,
	`total_vazias` integer DEFAULT 0 NOT NULL,
	`total_falhas` integer DEFAULT 0 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, `gatilho_evento` text DEFAULT '' NOT NULL, `gatilho_filtro` text DEFAULT '{}' NOT NULL, `gatilho_espera_min` integer DEFAULT 1 NOT NULL, `webhook_hash` text DEFAULT '' NOT NULL, `webhook_dica` text DEFAULT '' NOT NULL, `gatilho_pendente` text DEFAULT '' NOT NULL, `ultimo_gatilho_em` integer, `total_gatilhos` integer DEFAULT 0 NOT NULL, `total_juntados` integer DEFAULT 0 NOT NULL, `modelo` text DEFAULT '' NOT NULL, `esforco` text DEFAULT '' NOT NULL, `aprov_exec` text DEFAULT '' NOT NULL, `aprov_prompt` text DEFAULT '' NOT NULL, `aprov_selo` text DEFAULT '' NOT NULL, `aprov_em` integer, `aprov_por` text DEFAULT '' NOT NULL, `aprov_legado` integer DEFAULT false NOT NULL, `gatilho_via` text DEFAULT '' NOT NULL, `executar_em` text DEFAULT 'vps' NOT NULL, `no_desktop_slug` text DEFAULT '' NOT NULL, `proposta` text DEFAULT '' NOT NULL);

CREATE TABLE `nuvem_chaves` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`provedor` text NOT NULL,
	`apelido` text DEFAULT '' NOT NULL,
	`segredo` text NOT NULL,
	`impressao` text NOT NULL,
	`fim` text DEFAULT '' NOT NULL,
	`projeto` text DEFAULT '' NOT NULL,
	`concorrencia` integer,
	`saldo` text DEFAULT '' NOT NULL,
	`estado` text DEFAULT 'ok' NOT NULL,
	`erro` text DEFAULT '' NOT NULL,
	`pausada_ate` integer,
	`motivo_pausa` text DEFAULT '' NOT NULL,
	`usos` integer DEFAULT 0 NOT NULL,
	`usada_em` integer,
	`conferida_em` integer,
	`criado_por` text DEFAULT '' NOT NULL,
	`criado_via` text DEFAULT 'tela' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

