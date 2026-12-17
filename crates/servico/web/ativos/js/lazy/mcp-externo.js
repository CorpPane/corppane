// CorpPane MCP Externo — Fase 1 (W-11 / C-33 lazy):
// Seção "MCP para agentes externos" em Conexões → Integrações.
// Zero bytes na Faixa 1, zero estilo inline, zero URL externa fixa.

import { h, botao } from '../dom.js';
import { estado, souAdmin } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  seguro, preSeguro, quando, lista, obj, enc, ler, mudar, textoErro, Recurso,
  tabela, seletor, dialogoForm, confirmarDestrutivo, copiarTexto, cabSecao, seloEstado,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';

const BASE_MCP_TOKENS = '/api/v1/mcp/tokens';
const souPessoa = () => !!estado.eu && estado.eu.tipo_ator === 'pessoa';

const ESCOPOS_ORDEM = [
  ['leitura', 'Leitura', 'Regras, equipe, Drive/Wiki/Memória (leitura), conversas e servidores'],
  ['conversas', 'Conversas', 'Abrir subchats, mandar, falar, perguntar, atualizar e parar'],
  ['conhecimento', 'Conhecimento', 'Salvar e editar no Drive, Wiki e Memórias'],
  ['entregas', 'Entregas', 'Declarar entregas, registrar subidas e cobrar'],
  ['agenda', 'Agenda', 'Agendar mensagens, propor rotinas e ideias'],
  ['execucao', 'Execução (Nível 3)', 'Shell, orq_desktop, orq_chrome, orq_muse, orq_proxies, orq_nuvem, Colab, código e conectores diretos'],
];

const CHAVES_ESCOPO = ESCOPOS_ORDEM.map(([k]) => k);

function endpointMcp() {
  const origin = globalThis.location && globalThis.location.origin ? globalThis.location.origin : '';
  return `${origin}/mcp`;
}

export function configsClientesMcp(url, token = '<SEU_TOKEN_CP_MCP>') {
  return {
    claudeCode: `claude mcp add --transport http corppane ${url} --header "Authorization: Bearer ${token}"`,
    codex: `codex mcp add corppane --url ${url} --bearer-token-env-var CORPPANE_MCP_TOKEN`,
    cursor: JSON.stringify({
      mcpServers: {
        corppane: {
          url,
          headers: { Authorization: `Bearer ${token}` },
        },
      },
    }, null, 2),
    antigravity: JSON.stringify({
      mcpServers: {
        corppane: {
          serverUrl: url,
          headers: { Authorization: `Bearer ${token}` },
        },
      },
    }, null, 2),
  };
}

function botoesCopiaClientes(url, token) {
  const cfgs = configsClientesMcp(url, token);
  return h('div.acoes',
    botao('Claude CLI', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-mcp-claude' }, () => copiarTexto(cfgs.claudeCode, avisar)),
    botao('Codex', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-mcp-codex' }, () => copiarTexto(cfgs.codex, avisar)),
    botao('Cursor', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-mcp-cursor' }, () => copiarTexto(cfgs.cursor, avisar)),
    botao('Antigravity', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-mcp-antigravity' }, () => copiarTexto(cfgs.antigravity, avisar)),
  );
}

export class PainelMcpExterno {
  constructor({ aoMudar }) {
    this.aoMudar = aoMudar;
    this.rec = new Recurso((s) => ler(BASE_MCP_TOKENS, s).then((r) => r.dados), { aoMudar });
  }

  zerar() {
    this.rec.zerar();
  }

  render() {
    this.rec.carregar();
    const url = endpointMcp();
    const cab = cabSecao(
      'MCP para agentes externos',
      'Conecte Claude CLI, Codex, Cursor ou Antigravity ao CorpPane via Streamable HTTP.',
      souPessoa()
        ? botao('Novo token MCP', { classe: 'primario', icone: 'novo', 'data-acao': 'novo-token-mcp' }, () => this.abrirCriar())
        : null,
    );
    const cartaoEndpoint = h('article.cartao.orq-card', { 'data-mcp-externo-endpoint': '' },
      h('div.orq-card-cab',
        h('strong', 'Endpoint Streamable HTTP'),
        h('span.selo', 'Bearer cp_mcp_…'),
      ),
      h('p.n4t-quebra', h('code.n4t-codigo', url)),
      h('div.acoes',
        botao('Copiar endpoint', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-endpoint-mcp' }, () => copiarTexto(url, avisar)),
      ),
      h('p.apoio', 'Ferramentas externas liberadas conforme escopos: ', h('code', 'orq_muse'), ' (Meta Muse AI), ', h('code', 'orq_chrome'), ', ', h('code', 'orq_proxies'), ', ', h('code', 'orq_nuvem'), ' e ', h('code', 'orq_desktop'), '.'),
      h('p.apoio', 'Copiar configuração pronta (substitua o token após gerar):'),
      botoesCopiaClientes(url),
    );

    const corpo = this.rec.render((d) => {
      const tokens = lista(d.tokens);
      if (!tokens.length) {
        return h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhum token MCP externo criado ainda.');
      }
      return tabela(
        'Tokens MCP externos',
        ['Nome', 'Prefixo', 'Área', 'Escopos', 'Último uso', 'Estado', 'Ações'],
        tokens.map((t) => this.linhaToken(t)),
      );
    });

    return h('section.n4t-secao', { 'aria-label': 'MCP para agentes externos', 'data-mcp-externo': '1' },
      cab,
      cartaoEndpoint,
      corpo,
    );
  }

  linhaToken(t) {
    const id = txt(t.id);
    const revogado = t.revogado_em !== null && t.revogado_em !== undefined;
    const escopos = lista(t.escopos);
    return h('tr', { 'data-token-mcp': id },
      h('td', h('strong', seguro(t.nome))),
      h('td.mono', seguro(t.prefixo)),
      h('td.mono', seguro(t.area_id)),
      h('td', escopos.map((e) => [h('span.selo', seguro(e)), ' '])),
      h('td', t.ultimo_uso_em ? quando(t.ultimo_uso_em) : 'Nunca'),
      h('td', seloEstado(revogado ? 'revogado' : 'ativo')),
      h('td', !revogado && souPessoa()
        ? botao('Revogar', { classe: 'perigo pequeno', 'data-acao': 'revogar-token-mcp' }, () => this.revogar(t))
        : null),
    );
  }

  async revogar(t) {
    const ok = await confirmarDestrutivo({
      titulo: `Revogar ${txt(t.nome, 'este token')}?`,
      texto: 'Agentes externos com este token perdem acesso imediatamente. Isso não pode ser desfeito.',
      rotuloOk: 'Revogar token',
    });
    if (!ok) return;
    try {
      await mudar('POST', `${BASE_MCP_TOKENS}/${enc(t.id)}/revogar`, {});
      avisar('Token MCP externo revogado.');
      this.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  abrirCriar() {
    const nomeInp = h('input.campo', {
      type: 'text',
      maxlength: '80',
      autocomplete: 'off',
      placeholder: 'Ex.: Claude CLI PC',
      'aria-label': 'Nome do token',
      'data-campo': 'nome-token-mcp',
    });

    const areasAtivas = lista(estado.areas).filter((a) => !a.arquivada && txt(a.id));
    const opcoesArea = areasAtivas.length
      ? areasAtivas.map((a) => [txt(a.id), `${txt(a.nome, txt(a.id))} (${txt(a.id)})`])
      : [[txt(estado.areaAtiva, 'trabalho'), txt(estado.areaAtiva, 'trabalho')]];
    const selArea = seletor('Área do token', opcoesArea, txt(estado.areaAtiva, opcoesArea[0][0]), {
      'data-campo': 'area-token-mcp',
    });

    const selecionados = new Set(['leitura', 'conversas']);
    const avisoExecucao = h(
      'p.alerta',
      { role: 'alert', hidden: true, 'data-aviso-execucao': '' },
      'Atenção: o escopo execucao libera shell, orq_desktop, orq_chrome, orq_muse, orq_proxies, orq_nuvem, Colab, código e conectores diretos para agentes externos e exige confirmação Nível 3 de administrador.',
    );

    const checks = ESCOPOS_ORDEM.map(([chave, rotulo, desc]) => {
      const disabled = chave === 'execucao' && !souAdmin();
      const inp = h('input', {
        type: 'checkbox',
        checked: selecionados.has(chave) ? true : undefined,
        disabled: disabled ? true : undefined,
        'data-escopo-mcp': chave,
        on: {
          change: (e) => {
            if (e.target.checked) selecionados.add(chave);
            else selecionados.delete(chave);
            avisoExecucao.hidden = !selecionados.has('execucao');
          },
        },
      });
      return h('label.n4t-check',
        inp,
        h('span', h('strong', rotulo), h('span.apoio', ' — ', desc, disabled ? ' (somente administrador)' : '')),
      );
    });

    dialogoForm({
      titulo: 'Criar token MCP externo',
      rotuloOk: 'Criar token',
      corpo: [
        h('label.rotulo', 'Nome do token', nomeInp),
        h('label.rotulo', 'Área', selArea),
        h('div.lista', h('span.rotulo', 'Escopos permitidos'), ...checks),
        avisoExecucao,
      ],
      enviar: async () => {
        const nome = nomeInp.value.trim();
        if (!nome) throw 'Informe o nome do token.';
        if ([...nome].length > 80) throw 'O nome passa de 80 caracteres.';
        const escopos = CHAVES_ESCOPO.filter((k) => selecionados.has(k));
        if (!escopos.length) throw 'Selecione ao menos um escopo.';
        const area_id = selArea.value;
        let desafio_id;
        if (escopos.includes('execucao')) {
          desafio_id = await obterDesafio('admin_nivel3', {
            acao_codigo: 'mcp.tokens.criar',
            alvo: { nome, area_id, escopos },
          });
          if (!desafio_id) return false;
        }
        const corpo = { nome, area_id, escopos };
        if (desafio_id) corpo.desafio_id = desafio_id;
        const { dados } = await mudar('POST', BASE_MCP_TOKENS, corpo);
        const token = txt(obj(dados).token);
        this.rec.carregar(true);
        if (token) this.mostrarTokenCriado(token, obj(dados).registro);
        return true;
      },
    });
  }

  mostrarTokenCriado(token, registro) {
    const url = endpointMcp();
    const cfgs = configsClientesMcp(url, token);
    dialogoForm({
      titulo: `Token criado: ${txt(registro.nome)}`,
      rotuloOk: 'Concluir',
      mostrarCancelar: false,
      corpo: [
        h('p.nota.n4t-faixa-segura', { role: 'note' }, 'Copie este token agora: ele nunca mais será exibido pelo servidor.'),
        h('p.n4t-quebra', h('code.n4t-codigo', { 'data-token-criado': '' }, token)),
        h('div.acoes',
          botao('Copiar token', { classe: 'primario pequeno', icone: 'copiar', 'data-acao': 'copiar-token-criado' }, () => copiarTexto(token, avisar)),
        ),
        h('p.apoio', 'Configuração em 1 clique para clientes MCP:'),
        botoesCopiaClientes(url, token),
        h('details',
          h('summary', 'Ver comando Claude CLI / JSON Cursor'),
          preSeguro(cfgs.claudeCode, 'Comando Claude CLI'),
          preSeguro(cfgs.cursor, 'JSON Cursor'),
        ),
      ],
      enviar: async () => true,
    });
  }
}
