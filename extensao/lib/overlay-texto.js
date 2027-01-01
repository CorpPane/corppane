// Descrições humanas e seguras das ações da extensão para o overlay na aba (v0.5.7).
// - Zero vazamento de valores sensíveis: nunca expõe senhas, tokens, texto digitado ou valores preenchidos.
// - Produz texto claro em PT-BR para mostrar embaixo da aba o que a extensão está fazendo
//   e, quando precisa da pessoa, exatamente o que ela precisa fazer.

const PRODUTO = 'CorpPane';

const ROTULOS_MUSE = Object.freeze({
  estado: ['Verificando estado da Meta Muse AI...', 'Estado da Meta Muse AI verificado'],
  abrir: ['Abrindo Meta Muse AI...', 'Meta Muse AI aberta'],
  listar_conversas: ['Listando conversas da Meta Muse AI...', 'Conversas da Meta Muse AI listadas'],
  abrir_conversa: ['Abrindo conversa na Meta Muse AI...', 'Conversa aberta na Meta Muse AI'],
  nova_conversa: ['Iniciando nova conversa na Meta Muse AI...', 'Nova conversa criada na Meta Muse AI'],
  enviar: ['Enviando mensagem na Meta Muse AI...', 'Mensagem enviada na Meta Muse AI'],
  ler_mensagens: ['Lendo mensagens da Meta Muse AI...', 'Mensagens da Meta Muse AI lidas'],
  esperar: ['Aguardando resposta da Meta Muse AI...', 'Resposta da Meta Muse AI pronta'],
  expandir_pendente: ['Expandindo cartão pendente na Meta Muse AI...', 'Cartão pendente expandido'],
  aprovar: ['Aprovando etapa na Meta Muse AI...', 'Etapa aprovada na Meta Muse AI'],
  aprovar_todos: ['Aprovando etapas na Meta Muse AI...', 'Etapas aprovadas na Meta Muse AI'],
  recusar: ['Recusando etapa na Meta Muse AI...', 'Etapa recusada na Meta Muse AI'],
  parar: ['Interrompendo execução na Meta Muse AI...', 'Execução interrompida na Meta Muse AI'],
  cota: ['Verificando cota da Meta Muse AI...', 'Cota da Meta Muse AI atualizada'],
});

export function sanitizarTextoOverlay(texto, max = 180) {
  const limpo = String(texto ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/[\t\u0000-\u0008\u000b\u000c\u000e-\u001f]+/g, ' ')
    .replace(/[ ]{2,}/g, ' ')
    .trim();
  if (!limpo) return '';
  if (limpo.length <= max) return limpo;
  return `${limpo.slice(0, Math.max(1, max - 1)).trimEnd()}…`;
}

export function resumirUrlCurta(urlCru) {
  const s = String(urlCru || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    const caminho = u.pathname && u.pathname !== '/' ? u.pathname : '';
    const combinada = `${u.hostname}${caminho}`;
    return combinada.length > 52 ? `${combinada.slice(0, 51)}…` : combinada;
  } catch {
    return sanitizarTextoOverlay(s, 52);
  }
}

function resumirSeletor(sel) {
  const s = sanitizarTextoOverlay(sel, 40);
  return s || '';
}

function descreverPassoTecnico(acao, params = {}, fase = 'executando', dados = null) {
  const p = params && typeof params === 'object' ? params : {};
  const d = dados && typeof dados === 'object' ? dados : {};
  const emAndamento = fase === 'executando';

  if (acao && acao.startsWith('muse:')) {
    const op = acao.slice(5);
    const par = ROTULOS_MUSE[op];
    if (par) return emAndamento ? par[0] : par[1];
    return emAndamento ? `Executando Meta Muse AI (${op})...` : `Meta Muse AI (${op}) concluída`;
  }

  switch (acao) {
    case 'abrir': {
      const alvo = resumirUrlCurta(p.url || d.url);
      if (alvo) return emAndamento ? `Abrindo ${alvo}...` : `Aba aberta em ${alvo}`;
      return emAndamento ? 'Abrindo nova aba...' : 'Nova aba aberta';
    }
    case 'navegar': {
      const alvo = resumirUrlCurta(p.url || d.url);
      if (alvo) return emAndamento ? `Navegando para ${alvo}...` : `Página carregada: ${alvo}`;
      return emAndamento ? 'Navegando para a página...' : 'Navegação concluída';
    }
    case 'ativar_aba':
      return emAndamento ? 'Trazendo esta aba para frente...' : 'Aba trazida para frente';
    case 'fechar_aba':
      return emAndamento ? 'Fechando aba...' : 'Aba fechada';
    case 'ler':
      return emAndamento ? 'Lendo conteúdo e elementos da página...' : 'Conteúdo da página lido';
    case 'capturar':
    case 'print':
      return emAndamento ? 'Capturando imagem da aba...' : 'Captura da tela concluída';
    case 'clicar': {
      const textoAlvo = sanitizarTextoOverlay(p.texto ?? p.text ?? d.texto ?? '', 44);
      const sel = resumirSeletor(p.seletor ?? p.selector);
      if (p.arrastar_para || (typeof p.para_x === 'number' && typeof p.para_y === 'number')) {
        return emAndamento ? 'Arrastando elemento na página...' : 'Arraste concluído';
      }
      if (p.apenas_mover || p.mover) {
        if (textoAlvo) return emAndamento ? `Movendo cursor até "${textoAlvo}"...` : `Cursor sobre "${textoAlvo}"`;
        return emAndamento ? 'Movendo cursor na página...' : 'Cursor posicionado';
      }
      if (textoAlvo) {
        return emAndamento ? `Clicando em "${textoAlvo}"...` : `Clique em "${textoAlvo}" concluído`;
      }
      if (sel) {
        return emAndamento ? `Clicando em ${sel}...` : `Clique em ${sel} concluído`;
      }
      if (typeof p.x === 'number' && typeof p.y === 'number') {
        const pt = `(${Math.round(p.x)}, ${Math.round(p.y)})`;
        return emAndamento ? `Clicando na posição ${pt}...` : `Clique em ${pt} concluído`;
      }
      return emAndamento ? 'Clicando em elemento da página...' : 'Clique concluído';
    }
    case 'digitar': {
      // Nunca expõe o texto digitado no overlay (pode ser dado sensível ou PII).
      const sel = resumirSeletor(p.seletor ?? p.selector);
      if (sel) return emAndamento ? `Digitando no campo ${sel}...` : `Digitação em ${sel} concluída`;
      return emAndamento ? 'Digitando no campo ativo...' : 'Digitação concluída';
    }
    case 'preencher': {
      // Nunca expõe os valores preenchidos no overlay.
      const qtd = Array.isArray(p.campos) ? p.campos.length : 1;
      if (qtd > 1) return emAndamento ? `Preenchendo ${qtd} campos do formulário...` : `${qtd} campos preenchidos`;
      const sel = resumirSeletor(Array.isArray(p.campos) ? p.campos[0]?.seletor : (p.seletor ?? p.selector));
      if (sel) return emAndamento ? `Preenchendo campo ${sel}...` : `Campo ${sel} preenchido`;
      return emAndamento ? 'Preenchendo formulário...' : 'Preenchimento concluído';
    }
    case 'preencher_cofre': {
      // Exibe apenas o nome da chave/campo (jamais o segredo).
      const chave = sanitizarTextoOverlay(p.chave || d.chave || 'cofre', 36);
      return emAndamento
        ? `Preenchendo credencial segura (${chave})...`
        : `Credencial segura (${chave}) preenchida`;
    }
    case 'selecionar': {
      const rotulo = sanitizarTextoOverlay(p.rotulo ?? p.texto ?? d.rotulo ?? '', 36);
      const sel = resumirSeletor(p.seletor ?? p.selector);
      if (rotulo) return emAndamento ? `Selecionando "${rotulo}"...` : `Opção "${rotulo}" selecionada`;
      if (sel) return emAndamento ? `Selecionando opção em ${sel}...` : `Opção selecionada em ${sel}`;
      return emAndamento ? 'Selecionando opção na lista...' : 'Opção selecionada';
    }
    case 'tecla': {
      const tecla = sanitizarTextoOverlay(p.tecla ?? p.key ?? d.tecla ?? 'Enter', 24);
      return emAndamento ? `Pressionando tecla ${tecla}...` : `Tecla ${tecla} enviada`;
    }
    case 'rolar': {
      if (p.para === 'topo') return emAndamento ? 'Rolando para o topo da página...' : 'Página rolada para o topo';
      if (p.para === 'fim') return emAndamento ? 'Rolando para o fim da página...' : 'Página rolada para o fim';
      const dy = Number(p.dy ?? 400);
      if (dy < 0) return emAndamento ? 'Rolando a página para cima...' : 'Rolagem para cima concluída';
      return emAndamento ? 'Rolando a página para baixo...' : 'Rolagem concluída';
    }
    case 'esperar': {
      const textoEsp = sanitizarTextoOverlay(p.texto ?? p.text ?? '', 40);
      const sel = resumirSeletor(p.seletor ?? p.selector);
      if (textoEsp) {
        return emAndamento
          ? (p.ausente ? `Aguardando "${textoEsp}" desaparecer...` : `Aguardando "${textoEsp}" aparecer...`)
          : `Condição "${textoEsp}" atendida`;
      }
      if (sel) {
        return emAndamento
          ? (p.ausente ? `Aguardando ${sel} sumir...` : `Aguardando ${sel} carregar...`)
          : `Elemento ${sel} pronto`;
      }
      const ms = Number(p.ms ?? p.timeout_ms ?? 1000);
      const segs = Math.max(1, Math.round(ms / 1000));
      return emAndamento ? `Aguardando página estabilizar (${segs}s)...` : 'Espera concluída';
    }
    case 'avaliar':
      return emAndamento ? 'Consultando estado da página...' : 'Consulta na página concluída';
    case 'cookies':
      return emAndamento ? 'Consultando metadados de cookies...' : 'Metadados de cookies lidos';
    case 'rede':
      return emAndamento ? 'Lendo requisições de rede da aba...' : 'Requisições de rede lidas';
    case 'console':
      return emAndamento ? 'Lendo registros do console...' : 'Console da página lido';
    case 'transferir_arquivo': {
      const nome = sanitizarTextoOverlay(p.nome_arquivo || p.nome || '', 40);
      if (nome) return emAndamento ? `Anexando arquivo "${nome}"...` : `Arquivo "${nome}" anexado`;
      return emAndamento ? 'Anexando arquivo na página...' : 'Arquivo anexado';
    }
    case 'baixar': {
      const arq = sanitizarTextoOverlay(p.arquivo || p.filename || '', 40);
      if (arq) return emAndamento ? `Baixando "${arq}"...` : `Download de "${arq}" iniciado`;
      return emAndamento ? 'Baixando arquivo...' : 'Download iniciado';
    }
    case 'limpar_destaques':
      return emAndamento ? 'Limpando destaques na página...' : 'Destaques removidos';
    case 'muse': {
      const op = String(p.operacao || '').trim().toLowerCase();
      const par = ROTULOS_MUSE[op];
      if (par) return emAndamento ? par[0] : par[1];
      return emAndamento ? 'Operando Meta Muse AI...' : 'Ação na Meta Muse AI concluída';
    }
    case 'ajuda':
      return sanitizarTextoOverlay(p.motivo || 'Preciso da sua ajuda nesta aba.', 500);
    default:
      return emAndamento
        ? (acao ? `Executando ${acao}...` : 'Executando ação na aba...')
        : (acao ? `Ação ${acao} concluída.` : 'Ação concluída nesta aba.');
  }
}

/**
 * Monta título, subtítulo, detalhe e resumo curto para o overlay da aba.
 */
export function descreverAcaoOverlay({
  acao = '',
  params = {},
  contexto = '',
  fase = 'executando',
  dados = null,
  erro = '',
} = {}) {
  const ctxLimpo = sanitizarTextoOverlay(contexto, fase === 'ajuda' ? 500 : 180);

  if (fase === 'ajuda') {
    const motivo = ctxLimpo || sanitizarTextoOverlay(params?.motivo, 500) || 'Conclua a etapa solicitada nesta aba.';
    return {
      titulo: 'Sua ação é necessária nesta aba',
      subtitulo: motivo,
      detalhe: 'Quando terminar, clique em "Já fiz" aqui ou no painel lateral.',
      resumoCurto: 'Aguardando sua ação',
    };
  }

  if (fase === 'erro') {
    const passo = descreverPassoTecnico(acao, params, 'concluido', dados);
    const errLimpo = sanitizarTextoOverlay(erro || 'Não foi possível concluir a ação.', 180);
    return {
      titulo: `${PRODUTO} · Falha na ação`,
      subtitulo: errLimpo,
      detalhe: ctxLimpo || passo,
      resumoCurto: `Falha: ${sanitizarTextoOverlay(passo, 42)}`,
    };
  }

  const passo = descreverPassoTecnico(acao, params, fase, dados);

  if (fase === 'executando') {
    const usarCtx = Boolean(ctxLimpo);
    return {
      titulo: `${PRODUTO} atuando`,
      subtitulo: usarCtx ? ctxLimpo : passo,
      detalhe: usarCtx && ctxLimpo.toLowerCase() !== passo.toLowerCase() ? passo : '',
      resumoCurto: sanitizarTextoOverlay(passo.replace(/\.{3}$/, ''), 46),
    };
  }

  // concluido
  const usarCtx = Boolean(ctxLimpo);
  return {
    titulo: `${PRODUTO} pronto`,
    subtitulo: usarCtx ? ctxLimpo : passo,
    detalhe: usarCtx && ctxLimpo.toLowerCase() !== passo.toLowerCase() ? passo : '',
    resumoCurto: sanitizarTextoOverlay(passo, 46),
  };
}
