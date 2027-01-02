// Diálogo "Nova conversa" (W-17, C-19, C-29, S-22, S-25).
// Sem campo livre de URL para servidores_ferramentas (S-25).
// Modo padrão obrigatório { classe: "pergunta_sempre" } (M-18).

import { h, botao, limpar } from '../dom.js';
import {
  estado, souDonoOuAutorizado, atualizarSessao, emitir, lerPastaSalva, salvarPastaNo, logado, aindaValido, podeEscrever, rotuloNo,
  resolverPastasParaArea, pastaInvalidaParaArea, rotuloPerfilCredencial,
} from '../estado.js';
import { api, Intencao, ErroApi, mensagemAmigavel, resultadoDe, noEstadoDe } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { ROTULO_CONEXAO, ROTULO_CLASSE_MODO, txt, bytesUtf8, LIMITE_TEXTO, PRODUTO } from '../util.js';
import { ligarSimbolos } from './simbolos-agentes.js';

const CLASSES_OFERECIDAS = ['pergunta_sempre', 'aceita_edicoes', 'planejamento', 'automatico', 'sem_permissao'];

export function abrirNovaSessao(noPreferido) {
  if (!logado()) return null;
  // C-F6: `somente_leitura` (ou área arquivada) não abre conversa nesta área.
  if (!podeEscrever()) {
    avisar('Somente leitura nesta área: não dá para abrir conversa aqui.', true);
    return null;
  }
  // A-4 / C-F4: a conversa nasce na área em que o diálogo foi aberto; trocou no meio, não manda.
  const areaDoDialogo = estado.areaAtiva;
  ligarSimbolos(estado.sessoes);
  const gerDoDialogo = estado.geracaoArea;
  const nos = estado.nos.filter((n) => souDonoOuAutorizado(n));
  const selNo = h('select.campo', { name: 'no', required: true, 'aria-describedby': 'ns-no-ajuda' });
  const selAgente = h('select.campo', { name: 'agente', required: true });
  const selPerfil = h('select.campo', { name: 'perfil', required: true });
  const listaPastas = h('datalist', { id: 'ns-pastas' });
  const campoPasta = h('input.campo', { name: 'pasta', type: 'text', required: true, list: 'ns-pastas', placeholder: '/caminho/absoluto/da/pasta', autocomplete: 'off', spellcheck: 'false' });
  const sugestoes = h('div.anexos', { 'aria-label': 'Pastas permitidas pela política' });
  const selModo = h('select.campo', { name: 'modo' });
  const selModelo = h('select.campo', { name: 'modelo' });
  const selEsforco = h('select.campo', { name: 'esforco' });
  const campoPedido = h('textarea.campo', { name: 'primeiro_pedido', rows: '3', placeholder: 'Opcional' });
  const alerta = h('div.alerta', { role: 'alert', hidden: true });
  const ajudaNo = h('div.ajuda', { id: 'ns-no-ajuda' });
  const btAbrir = botao('Abrir conversa', { classe: 'primario', 'data-acao': 'confirmar-nova' });
  let intencao = new Intencao();
  let assinatura = '';

  const avancadas = h('details.ns-avancadas', { ...(nos.length ? {} : { open: true }) },
    h('summary', 'Opções avançadas'),
    h('div.ns-avancadas-corpo',
      h('label.rotulo', 'Máquina de destino', selNo, ajudaNo),
      h('label.rotulo', 'Perfil de credencial', selPerfil, h('span.ajuda', `Perfis criados na máquina. O ${PRODUTO} nunca vê segredos.`)),
      h('label.rotulo', 'Modo de permissão', selModo),
      h('label.rotulo', 'Modelo (opcional)', selModelo),
      h('label.rotulo', 'Esforço (opcional)', selEsforco),
    ),
  );
  const form = h('form.form-grade', { novalidate: true },
    h('label.rotulo', 'Pasta de trabalho', campoPasta, listaPastas),
    sugestoes,
    h('label.rotulo', 'Agente', selAgente),
    h('label.rotulo', 'Primeiro pedido (opcional)', campoPedido),
    avancadas,
    alerta,
  );

  if (!nos.length) {
    alerta.hidden = false;
    alerta.textContent = 'Nenhuma máquina em que você seja dono ou autorizado. Pareie uma máquina primeiro.';
    btAbrir.disabled = true;
  }
  limpar(selNo, nos.map((n) => h('option', { value: n.no }, `${rotuloNo(n) || n.no} · ${ROTULO_CONEXAO[n.estado_conexao] || txt(n.estado_conexao)}`)));
  const inicial = nos.find((n) => n.no === noPreferido) || nos.find((n) => n.estado_conexao === 'conectado') || nos[0];
  if (inicial) selNo.value = inicial.no;

  let estadoNo = null;
  let sondaCh = '';
  const noAtual = () => nos.find((n) => n.no === selNo.value);

  async function aoTrocarNo() {
    const n = noAtual();
    estadoNo = n && n.ultimo_estado && typeof n.ultimo_estado === 'object' ? n.ultimo_estado : null;
    ajudaNo.textContent = n && n.estado_conexao !== 'conectado' ? 'Esta máquina não está conectada agora; a abertura vai falhar até ela voltar.' : '';
    if (n && (!campoPasta.value || pastaInvalidaParaArea(campoPasta.value, areaDoDialogo))) {
      const salva = lerPastaSalva(n.no, areaDoDialogo);
      campoPasta.value = salva && !pastaInvalidaParaArea(salva, areaDoDialogo) ? salva : '';
    }
    preencherNo();
    if (n && n.estado_conexao === 'conectado') {
      try {
        const { dados } = await api.noEstado(n.no);
        const e = noEstadoDe(dados);
        if (e && typeof e === 'object' && (e.agentes || e.perfis || e.politica)) {
          estadoNo = e;
          preencherNo();
        }
      } catch {
        // fica com o último retrato
      }
    }
  }

  function preencherNo() {
    const e = estadoNo || {};
    const pol = e.politica && typeof e.politica === 'object' ? e.politica : {};
    const permitidos = Array.isArray(pol.agentes_permitidos) ? pol.agentes_permitidos : null;
    const agentes = (Array.isArray(e.agentes) ? e.agentes : []).filter((a) => a && a.instalado && (!permitidos || permitidos.includes(a.agente)));
    const agAnterior = selAgente.value;
    limpar(selAgente, agentes.map((a) => h('option', { value: a.agente }, `${txt(a.agente)}${a.versao ? ` ${txt(a.versao)}` : ''}`)));
    if (agentes.some((a) => a.agente === agAnterior)) selAgente.value = agAnterior;
    else if (agentes.length) selAgente.value = agentes[0].agente;
    const pastas = resolverPastasParaArea(pol.pastas_permitidas, areaDoDialogo);
    limpar(listaPastas, pastas.map((p) => h('option', { value: p })));
    limpar(sugestoes, pastas.map((p) => botao(p, { classe: 'pequeno', 'data-pasta': p }, () => {
      campoPasta.value = p;
      campoPasta.focus();
    })));
    if ((!campoPasta.value || pastaInvalidaParaArea(campoPasta.value, areaDoDialogo)) && pastas.length) {
      campoPasta.value = pastas[0];
    }
    if (pastas.length) campoPasta.placeholder = pastas[0];
    const permitidas = Array.isArray(pol.modos_permitidos) ? pol.modos_permitidos : null;
    const classes = CLASSES_OFERECIDAS.filter((c) => c === 'pergunta_sempre' || !permitidas || permitidas.includes(c));
    const modoAnterior = selModo.value || 'pergunta_sempre';
    limpar(selModo, classes.map((c) => h('option', { value: c }, ROTULO_CLASSE_MODO[c])));
    selModo.value = classes.includes(modoAnterior) ? modoAnterior : 'pergunta_sempre';
    aoTrocarAgente();
  }

  function aoTrocarAgente() {
    const e = estadoNo || {};
    const perfis = (Array.isArray(e.perfis) ? e.perfis : []).filter((p) => p && (!p.agente || p.agente === selAgente.value));
    const anterior = selPerfil.value;
    limpar(selPerfil, perfis.map((p) => h('option', { value: p.nome }, rotuloPerfilCredencial(p, true))));
    if (perfis.some((p) => p.nome === anterior)) selPerfil.value = anterior;
    else if (perfis.length) selPerfil.value = perfis[0].nome;
    const ag = selAgente.value;
    const n = noAtual();
    const ch = n && ag ? `${n.no}\0${ag}` : '';
    if (sondaCh === ch && ch) return;
    sondaCh = '';
    preencherOpcoes(null);
    if (n && n.estado_conexao === 'conectado' && ag) {
      sondaCh = ch;
      api.sondar(n.no, ag).then(({ dados }) => {
        if (selNo.value === n.no && selAgente.value === ag) preencherOpcoes(resultadoDe(dados).anuncio);
      }, () => {
        if (sondaCh === ch) sondaCh = '';
      });
    }
  }

  function preencherOpcoes(anuncio) {
    const opcoes = anuncio && Array.isArray(anuncio.opcoes) ? anuncio.opcoes : [];
    const op = (cat) => opcoes.find((o) => o && o.categoria === cat && Array.isArray(o.valores));
    const om = op('model');
    const oe = op('thought_level');
    limpar(selModelo, h('option', { value: '' }, 'Padrão do agente'), om ? om.valores.map((v) => h('option', { value: v.valor }, txt(v.nome) || v.valor)) : []);
    limpar(selEsforco, h('option', { value: '' }, 'Padrão do agente'), oe ? oe.valores.map((v) => h('option', { value: v.valor }, txt(v.nome) || v.valor)) : []);
  }

  selNo.addEventListener('change', aoTrocarNo);
  selAgente.addEventListener('change', aoTrocarAgente);

  function corpoPedido() {
    const c = {
      no: selNo.value,
      agente: selAgente.value,
      perfil: selPerfil.value,
      pasta: campoPasta.value.trim(),
      area: areaDoDialogo,
      modo: { classe: selModo.value || 'pergunta_sempre' },
    };
    if (selModelo.value) c.modelo = selModelo.value;
    if (selEsforco.value) c.esforco = selEsforco.value;
    if (campoPedido.value.trim()) c.primeiro_pedido = { texto: campoPedido.value };
    return c;
  }

  function erro(t) {
    alerta.hidden = false;
    alerta.textContent = t;
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    alerta.hidden = true;
    if (!aindaValido(gerDoDialogo, areaDoDialogo)) {
      dlg.close();
      if (logado()) avisar('A área mudou com o diálogo aberto; abra a nova conversa de novo.', true);
      return;
    }
    const c = corpoPedido();
    if (!c.no || !c.agente || !c.perfil) {
      avancadas.open = true;
      return erro('Escolha máquina, agente e perfil.');
    }
    if (!/^(\/|[A-Za-z]:[\\/])/.test(c.pasta)) return erro('Informe o caminho absoluto da pasta de trabalho.');
    if (c.primeiro_pedido && bytesUtf8(c.primeiro_pedido.texto) > LIMITE_TEXTO) return erro('O primeiro pedido passa de 200.000 bytes.');
    const ass = JSON.stringify(c);
    if (ass !== assinatura || intencao.concluida) {
      intencao = new Intencao();
      assinatura = ass;
    }
    btAbrir.disabled = true;
    try {
      const r = await intencao.executar('/api/v1/sessoes', { metodo: 'POST', corpo: c });
      if (!r) return;
      salvarPastaNo(c.no, c.pasta, areaDoDialogo);
      if (!aindaValido(gerDoDialogo, areaDoDialogo)) {
        dlg.close();
        if (logado()) avisar('A conversa foi aberta na área em que você clicou; ela aparece lá.');
        return;
      }
      if (r.status === 202 || r.dados.em_andamento) {
        dlg.close();
        avisar('Abertura aceita pela máquina; a conversa aparece na lista assim que abrir.');
        return;
      }
      const res = resultadoDe(r.dados);
      const id = typeof r.dados.sessao === 'string' ? r.dados.sessao : res.sessao;
      if (typeof id === 'string') {
        atualizarSessao(id, { sessao: id, no: c.no, agente: c.agente, pasta: c.pasta, perfil: c.perfil, area: areaDoDialogo, estado: 'livre', modo: res.modo, modelo: res.modelo, ultima_atividade: new Date().toISOString() });
        dlg.close();
        emitir('abrir-sessao', { sessao: id });
      }
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return;
      if (!aindaValido(gerDoDialogo, areaDoDialogo)) return;
      erro(`${mensagemAmigavel(e)}${e.codigo ? ` (código ${e.codigo})` : ''}${e.rede ? ' Clique em Abrir conversa para tentar de novo com a mesma chave.' : ''}`);
    } finally {
      btAbrir.disabled = !nos.length;
    }
  });

  const dlg = abrirDialogo({
    titulo: 'Nova conversa',
    corpo: [form],
    rodape: [botao('Cancelar', {}, () => dlg.close()), btAbrir],
  });
  btAbrir.addEventListener('click', (e) => {
    e.preventDefault();
    form.requestSubmit ? form.requestSubmit() : form.dispatchEvent(new Event('submit', { cancelable: true }));
  });
  aoTrocarNo();
  return dlg;
}
