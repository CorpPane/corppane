// Vista Conexões › Máquinas e pareamento (W-25, W-26, W-39, C-18, S-12..S-15, S-19, S-21, S-22).

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, emitir, souDonoOuAutorizado, souAdmin, sinalAreaAtual, geracaoValida, logado, rotuloNo } from '../estado.js';
import { api, chamar, enc, novaChave, ErroApi, mensagemAmigavel, resultadoDe, noEstadoDe } from '../api.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { blocoErro } from '../conversa.js';
import { esqueleto, estadoVazio } from '../vistas.js';
import { ROTULO_CONEXAO, txt, tempoRelativo, bytes, grupos4, dataHora } from '../util.js';
import { historico7d } from './n3b-maquinas.js';
import { capturarDetalhesAbertos, restaurarDetalhesAbertos } from './dom-patch.js';

/**
 * Erro do PUT /nos/{no}/autorizados. WIRE-1b-b2: 403 `no.isolamento_usuario_so` (o usuário do SO fixado
 * no pareamento é de outra pessoa) vale também para administrador e tem texto próprio.
 */
export function textoErroAutorizados(e) {
  if (e && e.codigo === 'no.isolamento_usuario_so') {
    return 'Esta máquina roda com o usuário do sistema de outra pessoa: os autorizados dela não mudam por aqui, nem para administrador. Peça a quem é dono desse usuário.';
  }
  return `${mensagemAmigavel(e)} (${e && e.codigo})`;
}

const SUBVISTAS_CONEXOES = [['maquinas', 'Máquinas']];

/** Leo: até 40 caracteres, sem controle nem marca invisível de direção ou largura zero. */
export const TETO_NOME_NO = 40;
// eslint-disable-next-line no-control-regex
const RE_NOME_PROIBIDO = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/u;
/** Texto de erro do nome da máquina, ou '' se vale (vazio volta ao hostname). */
export function erroNomeNo(v) {
  const s = String(v || '').trim();
  if ([...s].length > TETO_NOME_NO) return `Use até ${TETO_NOME_NO} caracteres.`;
  if (RE_NOME_PROIBIDO.test(s)) return 'O nome não pode ter caractere de controle nem invisível.';
  return '';
}
const nomeDoNo = (no) => rotuloNo(no) || txt(no.no);


export async function carregarNos() {
  if (!logado()) return;
  const ger = estado.geracaoArea;
  const sinal = sinalAreaAtual();
  try {
    const [{ dados: dn }, pares] = await Promise.all([
      api.nos(sinal),
      api.pareamentos(sinal).catch((e) => {
        if (e instanceof ErroApi && e.status === 401) throw e;
        return { dados: { pareamentos: [] } };
      }),
    ]);
    if (!geracaoValida(ger)) return;
    estado.nos = Array.isArray(dn.nos) ? dn.nos : [];
    estado.pareamentos = Array.isArray(pares.dados.pareamentos) ? pares.dados.pareamentos : [];
    estado.nosSituacao = 'ok';
    estado.nosErro = null;
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (e instanceof ErroApi && e.status === 401) return;
    if (!geracaoValida(ger)) return;
    estado.nosSituacao = 'erro';
    estado.nosErro = e;
  }
  emitir('nos-lista');
}

export async function carregarPareamentos() {
  if (!logado()) return;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.pareamentos(sinalAreaAtual());
    if (!geracaoValida(ger)) return;
    estado.pareamentos = Array.isArray(dados.pareamentos) ? dados.pareamentos : [];
    emitir('nos-lista');
  } catch {
    // mantém a lista anterior
  }
}

/**
 * Selo da relação da pessoa com a máquina. "autorizado" segue souDonoOuAutorizado
 * (S-22, C-18; Base-3, item 3.2): com a lista `autorizados`, só se a pessoa
 * constar nela; sem a lista (api-v1 a omite para quem não é dono nem
 * administrador, B-7), autorizado = não é administrador e não é o dono.
 */
export function rotuloRelacao(no) {
  const eu = estado.eu && estado.eu.pessoa;
  if (eu && no.dono === eu) return h('span.selo.marca', 'você é dono');
  if (souDonoOuAutorizado(no)) return h('span.selo.ok', `autorizado · máquina de ${txt(no.dono, 'outra pessoa')}`);
  return h('span.selo', `máquina de ${txt(no.dono, 'outra pessoa')}`);
}

/** Linha "autorizados:" só quando o servidor mandou a lista (dono/administrador). */
export function linhaAutorizados(no) {
  if (!Array.isArray(no.autorizados)) return null;
  return h('span', { 'data-autorizados': '' }, `autorizados: ${no.autorizados.length ? no.autorizados.join(', ') : 'nenhum'}`);
}

export class VistaNos {
  constructor(raiz, { aoNovaSessao, embutida = false } = {}) {
    this.raiz = raiz;
    this.aoNovaSessao = aoNovaSessao;
    this.embutida = !!embutida;
    this.subvista = 'maquinas';
    this.resultados = new Map(); // no → resultado de sondar
    this.errosTentativa = new Map();
    this.histEls = new Map(); // no → <details.n3b-hist7> preservado entre SSE
    this.tiqueId = null;
    this.desligar = [];
    this.corpo = h('div.lista');
    this.btParear = botao('Parear máquina', { classe: 'primario', icone: 'novo', 'data-acao': 'parear' }, () => this.parear());
    this.abas = new Map();

    if (this.embutida) {
      limpar(raiz, this.corpo);
    } else {
      const barraAbas = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Sub-vistas de Conexões' },
        SUBVISTAS_CONEXOES.map(([id, rot]) => {
          const b = h('button.sub-aba', {
            type: 'button',
            role: 'tab',
            'aria-selected': id === this.subvista ? 'true' : 'false',
            'data-subvista': id,
          }, rot);
          b.addEventListener('click', () => this.definirSubvista(id));
          this.abas.set(id, b);
          return b;
        }),
      );
      limpar(raiz,
        h('div.vista-cab', h('h1', 'Conexões'), this.btParear),
        barraAbas,
        this.corpo,
      );
    }
    this.desligar.push(ouvir('nos-lista', () => this.render()));
    // W-95: sair / 401 apaga sondagens e erros de pareamento da pessoa anterior.
    this.desligar.push(ouvir('estado-limpo', () => {
      this.pararTique();
      this.resultados.clear();
      this.errosTentativa.clear();
      this.histEls.clear();
      limpar(this.corpo);
    }));
  }

  garantirTique() {
    const c = estado.codigoPareamento;
    if (!c || !c.codigo) {
      this.pararTique();
      return;
    }
    const s = Math.floor((Date.parse(c.expira_em) - Date.now()) / 1000);
    if (s <= 0) {
      this.pararTique();
      return;
    }
    if (this.tiqueId) return;
    this.tiqueId = setInterval(() => this.tique(), 1000);
    if (this.tiqueId && typeof this.tiqueId.unref === 'function') this.tiqueId.unref();
  }

  pararTique() {
    if (this.tiqueId) clearInterval(this.tiqueId);
    this.tiqueId = null;
  }

  ocultar() {
    this.pararTique();
  }

  destruir() {
    this.pararTique();
    for (const d of this.desligar) d();
    this.desligar = [];
    this.histEls.clear();
  }

  definirSubvista(id) {
    if (!SUBVISTAS_CONEXOES.some((x) => x[0] === id)) id = 'maquinas';
    this.subvista = id;
    estado.subvista.conexoes = id;
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    if (this.btParear) this.btParear.hidden = id !== 'maquinas';
    this.render();
  }

  tique() {
    const c = estado.codigoPareamento;
    if (!c || !c.codigo || !this.elValidade || (this.raiz && this.raiz.isConnected === false)) {
      this.pararTique();
      return;
    }
    const s = Math.floor((Date.parse(c.expira_em) - Date.now()) / 1000);
    if (s <= 0) {
      this.elValidade.textContent = 'Código vencido. Gere outro.';
      this.pararTique();
      return;
    }
    this.elValidade.textContent = `Válido por ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
    if (s % 5 === 0 && !estado.pareamentoAoVivo) carregarPareamentos();
  }

  async parear() {
    if (!logado()) return; // W-95
    if (!this.embutida) this.definirSubvista('maquinas');
    if (this.btParear) this.btParear.disabled = true;
    const ger = estado.geracaoArea;
    try {
      const { dados } = await api.gerarPareamento(sinalAreaAtual());
      // M-2: código que volta depois do sair/troca não aparece (nem para a próxima pessoa).
      if (!logado() || !geracaoValida(ger)) return;
      const exp = dados.expira_em || new Date(Date.now() + 10 * 60 * 1000).toISOString();
      estado.codigoPareamento = { codigo: txt(dados.codigo), expira_em: exp, endereco: txt(dados.endereco) || location.host, executavel: txt(dados.executavel) || 'motor' };
      this.render();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!logado() || !geracaoValida(ger)) return;
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
    } finally {
      if (this.btParear) this.btParear.disabled = false;
    }
  }

  render() {
    if (estado.nosSituacao === 'carregando') {
      limpar(this.corpo, esqueleto(3));
      return;
    }
    if (estado.nosSituacao === 'erro') {
      limpar(this.corpo, blocoErro(estado.nosErro, () => carregarNos()));
      return;
    }
    const partes = [];
    const total = estado.nos.length;
    const online = estado.nos.filter((n) => n.estado_conexao === 'conectado').length;
    const aut = estado.nos.filter((n) => souDonoOuAutorizado(n)).length;
    partes.push(h('div.cx-resumo.cartao',
      h('div.cx-resumo-item', h('span.cx-resumo-num.num', `${online} de ${total}`), h('span.apoio', 'máquinas conectadas')),
      h('div.cx-resumo-item', h('span.cx-resumo-num.num', String(aut)), h('span.apoio', 'liberadas para você')),
      estado.pareamentos.length
        ? h('div.cx-resumo-item', h('span.cx-resumo-num.num', String(estado.pareamentos.length)), h('span.apoio', 'aguardando confirmação'))
        : null,
    ));

    const c = estado.codigoPareamento;
    if (c && c.codigo) {
      // W-26: comando posicional no executável já instalado; nunca "curl | sh" nem "irm | iex"
      const comando = `${c.executavel} parear ${c.endereco} ${c.codigo}`;
      this.elValidade = h('span.apoio.num');
      partes.push(h('section.cartao.pareamento', { 'aria-label': 'Código de pareamento' },
        h('h2', 'Código de pareamento'),
        h('div.codigo-par', { 'data-codigo': c.codigo }, c.codigo),
        this.elValidade,
        h('p', 'Na máquina que você quer conectar, com o motor já instalado e assinado, rode:'),
        h('div.comando-par', h('code', { 'data-comando': '' }, comando), botao('Copiar', { classe: 'pequeno' }, (e) => copiar(comando, e.currentTarget))),
        h('p.apoio', { 'data-dica-pasta-padrao': '1' }, 'Pasta padrão do nó: ~/corppane/areas/trabalho (Linux, scripts/instalar-servico.sh) ou %USERPROFILE%\\corppane\\areas\\trabalho (Windows, iniciar-no-processador.ps1). Para usar uma pasta que você já tem, passe --pasta ou -PastasPermitidas. Ao conectar, a área correspondente é vinculada automaticamente.'),
        h('p.apoio', 'O código é de uso único. Quando a máquina se conectar, a impressão digital aparece aqui para você conferir.'),
      ));
      this.tique();
      this.garantirTique();
    } else {
      this.elValidade = null;
      this.pararTique();
    }
    for (const t of estado.pareamentos) partes.push(this.cartaoTentativa(t));
    if (!estado.nos.length) {
      partes.push(estadoVazio('nos-vazio', 'Nenhuma máquina pareada', 'Pareie a máquina onde o motor roda para abrir conversas nela.',
        botao('Parear máquina', { classe: 'primario' }, () => this.parear())));
    }
    const ativosIds = new Set(estado.nos.map((n) => n && n.no).filter(Boolean));
    for (const k of this.histEls.keys()) if (!ativosIds.has(k)) this.histEls.delete(k);
    const abertosDet = capturarDetalhesAbertos(this.corpo);
    for (const no of estado.nos) partes.push(this.cartaoNo(no));
    limpar(this.corpo, ...partes);
    restaurarDetalhesAbertos(this.corpo, abertosDet);
  }

  cartaoTentativa(t) {
    const erro = this.errosTentativa.get(t.id);
    const btOk = botao('Confirmar', { classe: 'primario', 'data-acao': 'confirmar-pareamento' }, async () => {
      btOk.disabled = true;
      try {
        await api.confirmarPareamento(t.id, t.impressao_digital);
        this.errosTentativa.delete(t.id);
        estado.codigoPareamento = null;
        avisar('Máquina pareada.');
        await carregarNos();
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        this.errosTentativa.set(t.id, e.status === 409
          ? `A impressão digital não confere (HTTP 409, ${e.codigo}). O pareamento não foi concluído.`
          : `${mensagemAmigavel(e)} (${e.codigo})`);
        this.render();
      }
    });
    const btNao = botao('Recusar', { classe: 'perigo', 'data-acao': 'recusar-pareamento' }, async () => {
      btNao.disabled = true;
      try {
        await api.recusarPareamento(t.id);
        estado.pareamentos = estado.pareamentos.filter((x) => x.id !== t.id);
        this.render();
        carregarPareamentos();
      } catch (e) {
        btNao.disabled = false;
        if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo})`, true);
      }
    });
    return h('section.cartao.tentativa', { 'aria-label': 'Tentativa de pareamento aguardando confirmação', 'data-tentativa': t.id },
      h('div.no-cab', h('h2', 'Confirme o pareamento'), h('span.selo.vez', 'aguardando confirmação')),
      h('dl.no-detalhe',
        h('div', h('dt', 'Máquina'), h('dd', txt(t.maquina))),
        h('div', h('dt', 'Usuário'), h('dd', txt(t.usuario))),
        t.expira_em ? h('div', h('dt', 'Expira'), h('dd', dataHora(t.expira_em))) : null,
      ),
      h('div', h('div.apoio', 'Impressão digital da chave da máquina'), h('div.impressao', { 'data-impressao': txt(t.impressao_digital) }, grupos4(t.impressao_digital))),
      h('p.apoio', 'Compare caractere por caractere com a impressão mostrada no terminal da máquina. Só confirme se forem idênticas.'),
      erro ? h('div.alerta', { role: 'alert' }, erro) : null,
      h('div.acoes', btOk, btNao),
    );
  }

  cartaoNo(no) {
    const meu = souDonoOuAutorizado(no);
    const podeGerir = no.dono === (estado.eu && estado.eu.pessoa) || souAdmin();
    const ehDono = no.dono === (estado.eu && estado.eu.pessoa);
    const st = txt(no.estado_conexao, 'desconectado');
    const conectado = st === 'conectado';
    const e = meu && no.ultimo_estado && typeof no.ultimo_estado === 'object' ? no.ultimo_estado : null;
    const resumoBits = [];
    if (e && e.carga && Number.isFinite(e.carga.cpu_pct)) resumoBits.push(`CPU ${Math.round(e.carga.cpu_pct)}%`);
    if (e && Number.isFinite(e.sessoes_abertas)) resumoBits.push(`${e.sessoes_abertas} sess.`);
    if (no.versao_motor) resumoBits.push(`v${txt(no.versao_motor)}`);
    if (no.ultimo_sinal_em) resumoBits.push(tempoRelativo(no.ultimo_sinal_em));

    const acoesMais = [];
    let selAg = null;
    if (meu) {
      const agentes = e && Array.isArray(e.agentes) ? e.agentes.filter((a) => a && a.instalado) : [];
      if (agentes.length) {
        selAg = h('select.campo', { 'aria-label': 'Agente para sondar' }, agentes.map((a) => h('option', { value: a.agente }, txt(a.agente))));
        acoesMais.push(selAg);
      }
      acoesMais.push(
        botao('Sondar agente', { classe: 'fantasma pequeno', disabled: !conectado || !agentes.length, 'data-acao': 'sondar' }, (ev) => this.sondar(no, selAg ? selAg.value : '', ev.currentTarget)),
        botao('Atualizar estado', { classe: 'fantasma pequeno', disabled: !conectado }, (ev) => this.estadoAoVivo(no, ev.currentTarget)),
      );
    }
    if (podeGerir) {
      if (ehDono) acoesMais.push(botao('Áreas', { classe: 'fantasma pequeno', 'data-acao': 'areas-no' }, () => this.dialogoAreas(no)));
      acoesMais.push(
        botao('Renomear', { classe: 'fantasma pequeno', 'data-acao': 'renomear' }, () => this.dialogoRenomear(no)),
        botao('Autorizar usuário', { classe: 'fantasma pequeno', 'data-acao': 'autorizados' }, () => this.dialogoAutorizados(no)),
      );
      if (st !== 'revogado') acoesMais.push(botao('Revogar máquina', { classe: 'perigo pequeno', 'data-acao': 'revogar' }, () => this.revogar(no)));
    }

    const menuMais = acoesMais.length
      ? h('details.cx-mais-menu', { 'data-detalhe-chave': `no-menu:${no.no}` },
        h('summary', { 'aria-label': `Mais ações para ${nomeDoNo(no)}`, title: 'Mais ações' }, '⋯'),
        h('div.cx-mais-corpo', ...acoesMais))
      : null;

    const cabLinha = h('div.cx-card-topo',
      h('div.cx-card-id',
        h('span', { classe: `led estado-${st}`, 'aria-hidden': 'true' }),
        h('h2', nomeDoNo(no)),
        h('span.cs-estado.apoio', ROTULO_CONEXAO[st] || st),
        rotuloRelacao(no),
        resumoBits.length ? h('span.cx-card-resumo', resumoBits.join(' · ')) : null),
      h('div.cx-card-dir',
        meu ? botao('Abrir conversa', { classe: 'primario pequeno', disabled: !conectado, 'data-acao': 'abrir-no', title: 'Abrir conversa nesta máquina' }, (ev) => this.aoNovaSessao && this.aoNovaSessao(ev.currentTarget, no.no)) : null,
        menuMais),
    );

    const partes = [cabLinha];
    if (st === 'versao_incompativel') {
      partes.push(h('div.faixa.erro', { role: 'status' }, h('span.faixa-tit', 'Versão incompatível'), h('span', 'A máquina e o servidor não têm versão do contrato em comum. Nenhum comando é enviado até ela reconectar com versão compatível.')));
    }
    const metaNo = h('div.no-meta',
      h('span.mono', txt(no.no)),
      no.nome && no.maquina ? h('span', { 'data-hostname': '' }, `hostname ${txt(no.maquina)}`) : null,
      no.versao_motor ? h('span', `motor ${txt(no.versao_motor)}`) : null,
      no.ultimo_sinal_em ? h('span', `último sinal ${tempoRelativo(no.ultimo_sinal_em)}`) : null,
      h('span', `dono: ${txt(no.dono, '—')}`),
      linhaAutorizados(no));
    if (meu) {
      const res = this.resultados.get(no.no);
      if (res) partes.push(res);
      let hist = this.histEls ? this.histEls.get(no.no) : null;
      if (!hist) {
        hist = historico7d(no);
        if (this.histEls) this.histEls.set(no.no, hist);
      }
      partes.push(h('details.cx-detalhes', { 'data-detalhe-chave': `no-det:${no.no}` },
        h('summary', 'Detalhes'),
        h('div.cx-detalhes-corpo',
          metaNo,
          e ? detalheEstado(e) : h('p.apoio', 'Sem retrato de estado ainda.'),
          hist)));
    } else {
      partes.push(metaNo);
      partes.push(h('div.nota', { role: 'note' }, `Você não é dono desta máquina nem consta em autorizados. Detalhes, sondagem de agentes e abertura de conversas ficam indisponíveis${souAdmin() ? ', mesmo para administrador' : ''} (S-22).`));
    }
    return h('article.cartao.cartao-no.cx-maq', { 'data-no': no.no, 'aria-label': `Máquina ${nomeDoNo(no)}` }, ...partes);
  }

  async sondar(no, agente, bt) {
    if (!agente) return;
    bt.disabled = true;
    try {
      const dados = resultadoDe((await api.sondar(no.no, agente, true)).dados); // clique: resposta de agora, não a guardada
      const tipos = Array.isArray(dados.tipos_credencial) ? dados.tipos_credencial.join(', ') : '';
      const modos = Array.isArray(dados.modos_conhecidos) ? dados.modos_conhecidos.map((m) => txt(m.id)).join(', ') : '';
      this.resultados.set(no.no, h('div.nota', { role: 'status' },
        `Agente ${txt(dados.agente, agente)}: ${dados.instalado ? 'instalado' : 'não instalado'}${dados.versao ? ` · versão ${txt(dados.versao)}` : ''}${dados.versao_conhecida === false ? ' · versão fora da tabela' : ''}${tipos ? ` · credenciais: ${tipos}` : ''}${modos ? ` · modos: ${modos}` : ''}`));
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return;
      this.resultados.set(no.no, h('div.alerta', { role: 'alert' }, `${mensagemAmigavel(e)} (${e.codigo})`));
    }
    this.render();
  }

  async estadoAoVivo(no, bt) {
    bt.disabled = true;
    try {
      const { dados } = await api.noEstado(no.no);
      const e = noEstadoDe(dados);
      const alvo = estado.nos.find((x) => x.no === no.no);
      if (alvo && e) alvo.ultimo_estado = e;
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo})`, true);
    }
    this.render();
  }

  dialogoAutorizados(no) {
    let lista = Array.isArray(no.autorizados) ? [...no.autorizados] : [];
    const ul = h('ul.lista-autorizados');
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const campo = h('input.campo', { type: 'text', 'aria-label': 'Identificador da pessoa', placeholder: 'identificador da pessoa', autocomplete: 'off' });
    const desenhar = () => limpar(ul, lista.length ? lista.map((p) => h('li', h('span', p), botao('Remover', { classe: 'pequeno' }, () => {
      lista = lista.filter((x) => x !== p);
      desenhar();
    }))) : h('li.apoio', 'Ninguém além do dono.'));
    desenhar();
    const adicionar = () => {
      const v = campo.value.trim();
      if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(v)) {
        erro.hidden = false;
        erro.textContent = 'Identificador inválido (1 a 128 caracteres: letras, números e . _ : @ -).';
        return;
      }
      erro.hidden = true;
      if (!lista.includes(v)) lista.push(v);
      campo.value = '';
      desenhar();
    };
    campo.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        adicionar();
      }
    });
    const dlg = abrirDialogo({
      titulo: `Autorizados em ${nomeDoNo(no)}`,
      corpo: [h('p.apoio', 'Pessoas autorizadas podem ver o estado da máquina, sondar agentes e abrir conversas nela.'), ul, h('div.comp-linha', campo, botao('Adicionar', {}, adicionar)), erro],
      rodape: [
        botao('Cancelar', {}, () => dlg.close()),
        botao('Salvar', { classe: 'primario' }, async () => {
          try {
            await api.autorizados(no.no, lista);
            dlg.close();
            avisar('Autorizados atualizados.');
            carregarNos();
          } catch (e) {
            erro.hidden = false;
            erro.textContent = textoErroAutorizados(e);
          }
        }),
      ],
    });
  }

  /** Leo: nome de exibição da máquina (dono ou administrador); vazio volta ao hostname. */
  dialogoRenomear(no) {
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const campo = h('input.campo', { type: 'text', maxlength: String(TETO_NOME_NO), 'aria-label': 'Nome da máquina', placeholder: txt(no.maquina, 'nome da máquina'), autocomplete: 'off', value: txt(no.nome) });
    const salvar = async () => {
      const v = campo.value.trim();
      const msg = erroNomeNo(v);
      if (msg) {
        erro.hidden = false;
        erro.textContent = msg;
        return;
      }
      try {
        await chamar(`/api/v1/nos/${enc(no.no)}`, { metodo: 'PATCH', corpo: { nome: v || null }, chave: novaChave() });
        dlg.close();
        avisar(v ? `Máquina renomeada para ${v}.` : 'A máquina voltou a aparecer pelo hostname.');
        carregarNos();
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        erro.hidden = false;
        erro.textContent = `${mensagemAmigavel(e)} (${e && e.codigo})`;
      }
    };
    campo.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        salvar();
      }
    });
    const dlg = abrirDialogo({
      titulo: `Renomear ${nomeDoNo(no)}`,
      corpo: [h('p.apoio', `O nome aparece no lugar do hostname em todas as telas${no.maquina ? ` (hostname: ${txt(no.maquina)})` : ''}. Deixe vazio para voltar ao hostname.`), campo, erro],
      rodape: [botao('Cancelar', {}, () => dlg.close()), botao('Salvar', { classe: 'primario', 'data-acao': 'salvar-nome' }, salvar)],
    });
    campo.focus();
  }

  /** Liga ou desliga áreas de trabalho nesta máquina (`/api/v1/nos/{no}/areas`). */
  async dialogoAreas(no) {
    const listaEl = h('ul.lista-autorizados', { 'data-lista-areas-no': no.no });
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const areasDisponiveis = (Array.isArray(estado.areas) ? estado.areas : []).filter((a) => a && a.id && !a.arquivada);
    const opcoesAreas = areasDisponiveis.length ? areasDisponiveis : [{ id: 'trabalho', nome: 'Trabalho' }];
    const selArea = h('select.campo', { 'aria-label': 'Área', 'data-campo': 'area-no' },
      opcoesAreas.map((a) => h('option', { value: txt(a.id) }, `${txt(a.nome, a.id)} (${txt(a.id)})`)));

    const pastasPermitidas = (no.ultimo_estado && no.ultimo_estado.politica && Array.isArray(no.ultimo_estado.politica.pastas_permitidas))
      ? no.ultimo_estado.politica.pastas_permitidas.filter((p) => typeof p === 'string' && p.trim())
      : [];
    const sugerirPasta = (areaId) => pastasPermitidas.find((p) => p.endsWith(`/${areaId}`) || p.endsWith(`\\${areaId}`)) || pastasPermitidas[0] || '';
    let ultimaSugerida = sugerirPasta(selArea.value);
    const campoRaiz = h('input.campo.mono', {
      type: 'text',
      value: ultimaSugerida,
      placeholder: '/srv/areas/trabalho ou C:\\areas\\trabalho',
      autocomplete: 'off',
      spellcheck: 'false',
      'aria-label': 'Pasta raiz da área nesta máquina',
      'data-campo': 'raiz-no',
    });
    selArea.addEventListener('change', () => {
      const nova = sugerirPasta(selArea.value);
      if (!campoRaiz.value.trim() || campoRaiz.value === ultimaSugerida) {
        campoRaiz.value = nova;
        ultimaSugerida = nova;
      }
    });
    const sugestoesEl = pastasPermitidas.length
      ? h('div.acoes', pastasPermitidas.map((p) => botao(p, { classe: 'pequeno', 'data-pasta-sugestao': p }, () => {
        campoRaiz.value = p;
        ultimaSugerida = p;
        campoRaiz.focus();
      })))
      : null;

    const campoTeto = h('input.campo', {
      type: 'number',
      min: '1',
      max: '1000',
      placeholder: 'Opcional (1–1000)',
      'aria-label': 'Teto de sessões (opcional)',
      'data-campo': 'teto-sessoes-no',
    });

    const formatarErro = (e) => (e && typeof e === 'object' ? `${mensagemAmigavel(e)}${e.codigo ? ` (${e.codigo})` : ''}` : txt(e, 'Falha na operação.'));

    const desligar = async (areaId, bt) => {
      erro.hidden = true;
      bt.disabled = true;
      try {
        const { obterDesafio } = await import('./n4t-desafio.js');
        const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'nos.area.desligar', alvo: { no: no.no, area: areaId } });
        if (!desafioId) return;
        await chamar(`/api/v1/nos/${enc(no.no)}/areas/${enc(areaId)}`, {
          metodo: 'DELETE',
          corpo: { desafio_id: desafioId },
          chave: novaChave(),
        });
        avisar(`Área ${areaId} desligada de ${nomeDoNo(no)}.`);
        await carregarVinculos();
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        erro.hidden = false;
        erro.textContent = formatarErro(e);
      } finally {
        bt.disabled = false;
      }
    };

    const desenharVinculos = (itens) => {
      if (!itens.length) {
        limpar(listaEl, h('li.apoio', 'Nenhuma área ligada ainda. Quando houver mais de uma máquina, ligue as áreas para habilitar a escolha automática.'));
        return;
      }
      limpar(listaEl, itens.map((it) => {
        const areaId = txt(it.area);
        const btDes = botao('Desligar', { classe: 'pequeno perigo', 'data-acao': 'desligar-area', 'data-area': areaId }, (ev) => desligar(areaId, ev.currentTarget));
        return h('li',
          h('div',
            h('strong', areaId),
            ' · ',
            h('span.mono', txt(it.raiz_no)),
            it.teto_sessoes != null ? ` · teto ${it.teto_sessoes}` : '',
          ),
          btDes,
        );
      }));
    };

    const carregarVinculos = async () => {
      limpar(listaEl, h('li.apoio', 'Carregando áreas ligadas…'));
      try {
        const { dados } = await chamar(`/api/v1/nos/${enc(no.no)}/areas`);
        desenharVinculos(Array.isArray(dados && dados.areas) ? dados.areas : []);
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        limpar(listaEl);
        erro.hidden = false;
        erro.textContent = formatarErro(e);
      }
    };

    const btLigar = botao('Ligar área', { classe: 'primario', 'data-acao': 'ligar-area' }, async () => {
      erro.hidden = true;
      const areaId = selArea.value.trim();
      const raizNo = campoRaiz.value.trim();
      const tetoTxt = campoTeto.value.trim();
      let tetoSessoes = null;
      if (!areaId) {
        erro.hidden = false;
        erro.textContent = 'Escolha uma área.';
        return;
      }
      if (!/^(?:\/|[A-Za-z]:[\\/])/.test(raizNo) || raizNo.split(/[\\/]/).includes('..') || raizNo.length < 2 || raizNo.length > 1024) {
        erro.hidden = false;
        erro.textContent = 'Informe o caminho absoluto da pasta raiz da área nesta máquina (sem "..").';
        return;
      }
      if (tetoTxt) {
        const n = Number(tetoTxt);
        if (!Number.isInteger(n) || n < 1 || n > 1000) {
          erro.hidden = false;
          erro.textContent = 'Teto de sessões deve ser um número inteiro entre 1 e 1000.';
          return;
        }
        tetoSessoes = n;
      }
      btLigar.disabled = true;
      try {
        const { obterDesafio } = await import('./n4t-desafio.js');
        const alvo = { no: no.no, area: areaId, raiz_no: raizNo, teto_sessoes: tetoSessoes };
        const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'nos.area.ligar', alvo });
        if (!desafioId) return;
        await chamar(`/api/v1/nos/${enc(no.no)}/areas/${enc(areaId)}`, {
          metodo: 'PUT',
          corpo: { raiz_no: raizNo, teto_sessoes: tetoSessoes, desafio_id: desafioId },
          chave: novaChave(),
        });
        avisar(`Área ${areaId} ligada em ${nomeDoNo(no)}.`);
        await carregarVinculos();
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        erro.hidden = false;
        erro.textContent = formatarErro(e);
      } finally {
        btLigar.disabled = false;
      }
    });

    const dlg = abrirDialogo({
      titulo: `Áreas em ${nomeDoNo(no)}`,
      corpo: [
        h('p.apoio', 'Ligue esta máquina às áreas em que ela pode abrir conversas automaticamente.'),
        listaEl,
        h('label.rotulo', 'Área', selArea),
        h('label.rotulo', 'Pasta raiz nesta máquina', campoRaiz),
        sugestoesEl,
        h('label.rotulo', 'Teto de sessões nesta área (opcional)', campoTeto),
        erro,
      ],
      rodape: [botao('Fechar', {}, () => dlg.close()), btLigar],
    });
    await carregarVinculos();
  }

  async revogar(no) {
    const ok = await confirmar({
      titulo: 'Revogar esta máquina?',
      texto: `A conexão de ${nomeDoNo(no)} cai na hora e a máquina volta ao estado desparelhado. Para usá-la de novo será preciso parear outra vez.`,
      rotuloOk: 'Revogar máquina',
      perigo: true,
    });
    if (!ok) return;
    try {
      await api.revogar(no.no);
      avisar('Máquina revogada.');
      await carregarNos();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo})`, true);
    }
  }
}

function fmtTaxaBps(v) {
  if (!Number.isFinite(v)) return '—';
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} MB/s`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)} kB/s`;
  return `${Math.round(v)} B/s`;
}

function detalheEstado(e) {
  const pol = e.politica && typeof e.politica === 'object' ? e.politica : null;
  const lim = e.limites && typeof e.limites === 'object' ? e.limites : null;
  const ci = e.config_imposta && typeof e.config_imposta === 'object' ? e.config_imposta : null;
  const cg = e.carga && typeof e.carga === 'object' ? e.carga : null;
  const itens = [
    ['Motor', txt(e.motor, '—')],
    ['Sessões abertas', Number.isFinite(e.sessoes_abertas) ? String(e.sessoes_abertas) : '—'],
    ['Sessões rodando', Number.isFinite(e.sessoes_rodando) ? String(e.sessoes_rodando) : '—'],
    ['Sessões acordadas', Number.isFinite(e.sessoes_acordadas) ? String(e.sessoes_acordadas) : '—'],
    ['Memória', Number.isFinite(e.memoria_bytes) ? bytes(e.memoria_bytes) : '—'],
  ];
  if (cg) {
    if (Number.isFinite(cg.cpu_pct)) itens.push(['CPU', `${Math.round(cg.cpu_pct)}%`]);
    const ramPct = Number.isFinite(cg.ram_pct)
      ? cg.ram_pct
      : (Number.isFinite(cg.mem_total_bytes) && cg.mem_total_bytes > 0 && Number.isFinite(cg.mem_disponivel_bytes)
        ? ((cg.mem_total_bytes - cg.mem_disponivel_bytes) / cg.mem_total_bytes) * 100
        : null);
    if (ramPct != null) {
      const detRam = Number.isFinite(cg.mem_total_bytes) && Number.isFinite(cg.mem_disponivel_bytes)
        ? ` (${bytes(Math.max(0, cg.mem_total_bytes - cg.mem_disponivel_bytes))} / ${bytes(cg.mem_total_bytes)})`
        : '';
      itens.push(['RAM', `${Math.round(ramPct)}%${detRam}`]);
    }
    const discoPct = Number.isFinite(cg.disco_pct)
      ? cg.disco_pct
      : (Number.isFinite(cg.disco_total_bytes) && cg.disco_total_bytes > 0 && Number.isFinite(cg.disco_livre_bytes)
        ? ((cg.disco_total_bytes - cg.disco_livre_bytes) / cg.disco_total_bytes) * 100
        : null);
    if (discoPct != null) {
      const detDisco = Number.isFinite(cg.disco_livre_bytes) ? ` (${bytes(cg.disco_livre_bytes)} livres)` : '';
      itens.push(['Disco', `${Math.round(discoPct)}%${detDisco}`]);
    } else if (Number.isFinite(cg.disco_livre_bytes)) {
      itens.push(['Disco livre', bytes(cg.disco_livre_bytes)]);
    }
    if (Number.isFinite(cg.rede_rx_bps) || Number.isFinite(cg.rede_tx_bps)) {
      itens.push(['Rede', `↓ ${fmtTaxaBps(cg.rede_rx_bps || 0)} · ↑ ${fmtTaxaBps(cg.rede_tx_bps || 0)}`]);
    }
  }
  itens.push(
    ['Impõe limites', lim ? `${lim.por_sessao ? 'por sessão' : 'sem limite por sessão'} · ${lim.no ? 'no nó' : 'sem limite no nó'}` : 'não informado'],
    ['Configuração imposta', ci ? (ci.ativa === true ? 'ativa' : ci.ativa === false ? 'não' : 'não sabe dizer') : 'não informado'],
    ['Política', pol ? (pol.valida ? 'válida' : `inválida${pol.motivo ? `: ${txt(pol.motivo)}` : ''}`) : 'não informado'],
  );
  const agentes = Array.isArray(e.agentes) ? e.agentes : [];
  const perfis = Array.isArray(e.perfis) ? e.perfis : [];
  return h('div',
    h('dl.no-detalhe', itens.map(([k, v]) => h('div', h('dt', k), h('dd', v)))),
    agentes.length ? h('div.apoio', `Agentes: ${agentes.map((a) => `${txt(a.agente)}${a.instalado ? (a.versao ? ` ${txt(a.versao)}` : '') : ' (não instalado)'}`).join(', ')}`) : null,
    perfis.length ? h('div.apoio', `Perfis: ${perfis.map((p) => `${txt(p.nome)} (${txt(p.tipo)}, ${txt(p.estado)})`).join(', ')}`) : null,
  );
}

function copiar(texto, bt) {
  const original = bt && bt.dataset && bt.dataset.rotuloOrig ? bt.dataset.rotuloOrig : (bt ? bt.textContent : 'Copiar');
  if (bt && bt.dataset && !bt.dataset.rotuloOrig) bt.dataset.rotuloOrig = original;
  const marcar = (msg, ok) => {
    if (!bt) return;
    bt.textContent = msg;
    if (ok && typeof bt.setAttribute === 'function') bt.setAttribute('data-copiado', '1');
    const t = setTimeout(() => {
      bt.textContent = original;
      if (typeof bt.removeAttribute === 'function') bt.removeAttribute('data-copiado');
    }, 1500);
    if (t && typeof t.unref === 'function') t.unref();
  };
  try {
    const p = navigator.clipboard && navigator.clipboard.writeText(texto);
    if (p && p.then) p.then(() => marcar('Copiado', true), () => marcar('Não copiou', false));
  } catch {
    marcar('Não copiou', false);
  }
}
