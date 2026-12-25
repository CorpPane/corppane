// Sub-vista Conexões › Servidores, cartões de telemetria <progress> e painéis de Tarefas/Túneis
// (CADERNO-TELA-SERVIDORES v1.1 W-143, W-144, W-148, W-151 + R2-1/R2-4).

import { h, botao, limpar, icone } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { estado, ehSoApps, souAdmin, souDonoOuAutorizado } from '../estado.js';
import { api, ErroApi, mensagemAmigavel, noEstadoDe } from '../api.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { txt, tempoRelativo, prazo } from '../util.js';
import {
  apiServidores, storeServidores, AMBIENTES, ESTADOS_CONEXAO,
  ROTULO_ESTADO_SRV, ROTULO_TRANSPORTE, ROTULO_AMBIENTE, ROTULO_TAREFA, ROTULO_TUNEL, ROTULO_TIPO_BIND,
  ambienteCritico, servidorBloqueado, revelarSpan, revelarTexto, garantirCssServidores, copiarTextoSeguro, chaveDaIntencao, avisoEncerrarTunel,
  podeGerirServidores, criarCartaoOperacaoRemota,
} from './servidores-api.js';

export { criarCartaoOperacaoRemota };

function ehPessoa() {
  return !ehSoApps() && (!estado.eu || estado.eu.tipo_ator === 'pessoa');
}

function classeLed(est) {
  if (est === 'online' || est === 'conectado') return 'estado-conectado';
  if (est === 'chave_alterada') return 'estado-erro';
  if (est === 'degradado' || est === 'aguardando_host_key') return 'estado-esperando_permissao';
  return 'estado-desconectado';
}

function classeFaixaProgresso(pct) {
  if (pct >= 95) return 'srv-prog progresso-critico';
  if (pct >= 80) return 'srv-prog progresso-aviso';
  return 'srv-prog progresso-ok';
}

function barraTelemetria(rotulo, valor, maximo, textoValor, titulo) {
  const numVal = Number(valor);
  const numMax = Number(maximo) || 100;
  const pct = numMax > 0 ? Math.min(100, Math.max(0, (numVal / numMax) * 100)) : 0;
  return h('div.srv-tel-item', titulo ? { title: titulo } : null,
    h('div.srv-tel-cab', h('span.srv-tel-rot', rotulo), h('span.num.srv-tel-val', textoValor)),
    h('progress', {
      classe: classeFaixaProgresso(pct),
      value: Math.min(numMax, Math.max(0, numVal)),
      max: numMax,
      'aria-label': `Uso de ${rotulo}`,
    }),
  );
}

function formatarUptimeSeg(seg) {
  const s = Math.floor(Number(seg));
  if (!Number.isFinite(s) || s < 0) return null;
  if (s < 60) return '< 1m';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function formatarMemoria(usadaMib, totalMib) {
  const u = Math.max(0, Number(usadaMib) || 0);
  const t = Math.max(0, Number(totalMib) || 0);
  if (t <= 0) return null;
  const pct = Math.min(100, Math.round((u / t) * 100));
  if (t >= 1024) {
    return {
      usado: u,
      total: t,
      texto: `${(u / 1024).toFixed(1)} / ${(t / 1024).toFixed(1)} GiB (${pct}%)`,
    };
  }
  return {
    usado: u,
    total: t,
    texto: `${Math.round(u)} / ${Math.round(t)} MiB (${pct}%)`,
  };
}

function normalizarTelemetria(tel) {
  if (!tel || typeof tel !== 'object') return null;
  const so = txt(tel.so_kernel || tel.so).trim() || null;
  const uptime = typeof tel.uptime === 'string' && tel.uptime.trim()
    ? tel.uptime.trim()
    : formatarUptimeSeg(tel.uptime_s);
  const cpusRaw = Number(tel.cpus);
  const cpus = Number.isFinite(cpusRaw) && cpusRaw > 0 ? Math.round(cpusRaw) : null;
  const cpuVal = tel.cpu_pct !== null && tel.cpu_pct !== undefined && Number.isFinite(Number(tel.cpu_pct))
    ? Math.max(0, Math.min(100, Number(tel.cpu_pct)))
    : null;
  const loadArr = Array.isArray(tel.loadavg) ? tel.loadavg.map(Number).filter(Number.isFinite) : [];
  const load1 = loadArr.length > 0 ? loadArr[0] : null;
  const loadTexto = loadArr.length > 0 ? `Load ${loadArr.map((v) => v.toFixed(2)).join(' / ')}` : null;

  let ram = null;
  if (tel.ram_total_mib !== undefined && tel.ram_total_mib !== null && Number(tel.ram_total_mib) > 0) {
    ram = formatarMemoria(tel.ram_usada_mib, tel.ram_total_mib);
  } else if (tel.ram_total_gib !== undefined && tel.ram_total_gib !== null && Number(tel.ram_total_gib) > 0) {
    const tG = Number(tel.ram_total_gib);
    const uG = Math.max(0, Number(tel.ram_usada_gib) || 0);
    const pct = Math.min(100, Math.round((uG / tG) * 100));
    ram = { usado: uG, total: tG, texto: `${uG.toFixed(1)} / ${tG.toFixed(1)} GiB (${pct}%)` };
  } else if (tel.ram_pct !== undefined && tel.ram_pct !== null && Number.isFinite(Number(tel.ram_pct))) {
    const pct = Math.min(100, Math.max(0, Math.round(Number(tel.ram_pct))));
    ram = { usado: pct, total: 100, texto: `${pct}%` };
  }

  let disco = null;
  const discoTot = tel.disco_raiz_total_gib ?? tel.disco_total_gib;
  const discoUso = tel.disco_raiz_usado_gib ?? tel.disco_usado_gib;
  if (discoTot !== undefined && discoTot !== null && Number(discoTot) > 0) {
    const tG = Number(discoTot);
    const uG = Math.max(0, Number(discoUso) || 0);
    const pctRaw = tel.disco_raiz_pct !== undefined && tel.disco_raiz_pct !== null && Number.isFinite(Number(tel.disco_raiz_pct))
      ? Number(tel.disco_raiz_pct)
      : (uG / tG) * 100;
    const pct = Math.min(100, Math.max(0, Math.round(pctRaw)));
    disco = { usado: uG, total: tG, texto: `${uG.toFixed(1)} / ${tG.toFixed(1)} GiB (${pct}%)` };
  } else if (tel.disco_pct !== undefined && tel.disco_pct !== null && Number.isFinite(Number(tel.disco_pct))) {
    const pct = Math.min(100, Math.max(0, Math.round(Number(tel.disco_pct))));
    disco = { usado: pct, total: 100, texto: `${pct}%` };
  }

  const temMetricas = cpuVal !== null || load1 !== null || ram !== null || disco !== null || so !== null || uptime !== null;
  return temMetricas ? { so, uptime, cpus, cpuVal, load1, loadTexto, ram, disco } : null;
}

function telemetriaDoNo(item) {
  const cg = item && item.ultimo_estado && typeof item.ultimo_estado === 'object'
    ? item.ultimo_estado.carga
    : null;
  if (!cg || typeof cg !== 'object') return null;
  const tel = {};
  if (cg.cpus !== null && cg.cpus !== undefined) tel.cpus = cg.cpus;
  if (cg.cpu_pct !== null && cg.cpu_pct !== undefined) tel.cpu_pct = cg.cpu_pct;
  if (cg.carga_1m !== null && cg.carga_1m !== undefined && Number.isFinite(Number(cg.carga_1m))) {
    tel.loadavg = [Number(cg.carga_1m)];
  }
  if (Number(cg.mem_total_bytes) > 0 && cg.mem_disponivel_bytes !== null && cg.mem_disponivel_bytes !== undefined && Number.isFinite(Number(cg.mem_disponivel_bytes))) {
    const totB = Number(cg.mem_total_bytes);
    const dispB = Math.max(0, Number(cg.mem_disponivel_bytes));
    tel.ram_total_mib = totB / 1048576;
    tel.ram_usada_mib = Math.max(0, totB - dispB) / 1048576;
  } else if (cg.ram_pct !== null && cg.ram_pct !== undefined && Number.isFinite(Number(cg.ram_pct))) {
    tel.ram_pct = Number(cg.ram_pct);
  }
  if (Number(cg.disco_total_bytes) > 0 && cg.disco_livre_bytes !== null && cg.disco_livre_bytes !== undefined && Number.isFinite(Number(cg.disco_livre_bytes))) {
    const totB = Number(cg.disco_total_bytes);
    const livB = Math.max(0, Number(cg.disco_livre_bytes));
    tel.disco_raiz_total_gib = totB / 1073741824;
    tel.disco_raiz_usado_gib = Math.max(0, totB - livB) / 1073741824;
    if (cg.disco_pct !== null && cg.disco_pct !== undefined) tel.disco_raiz_pct = cg.disco_pct;
  } else if (cg.disco_pct !== null && cg.disco_pct !== undefined && Number.isFinite(Number(cg.disco_pct))) {
    tel.disco_pct = Number(cg.disco_pct);
  }
  return tel;
}

function rotuloSonda(item, ehNo) {
  if (item.cache_hit) {
    const idade = Number.isFinite(Number(item.cache_idade_s))
      ? `há ${Math.round(Number(item.cache_idade_s))} s`
      : (item.verificado_em ? tempoRelativo(item.verificado_em) : 'recente');
    return `${idade} · em cache`;
  }
  const em = item.verificado_em || (ehNo ? ((item.ultimo_estado && item.ultimo_estado.carga && item.ultimo_estado.carga.lido_em) || item.ultimo_sinal_em) : null);
  const rel = em ? tempoRelativo(em) : '';
  return rel ? `sondado ${rel}` : 'sem sonda recente';
}

/** Monta a sub-vista completa Conexões › Servidores (W-143, W-144, W-151). */
export function montarPainelServidores(el, deps = {}) {
  const store = deps.store || storeServidores;
  const apiSrv = deps.api || apiServidores;
  if (ehSoApps()) {
    limpar(el, h('div.faixa.erro', { role: 'alert' }, 'Aba Servidores indisponível no escopo somente aplicativos (403).'));
    return { atualizar() {}, async recarregar() {}, destruir() {} };
  }
  garantirCssServidores();

  let busca = '';
  let categoria = 'todos'; // todos | ssh | nos
  let filtroAmbiente = '';
  let filtroEstado = '';
  const sondando = new Set();
  const subAberto = new Map(); // servidor_id -> 'tarefas' | 'tuneis'
  const dadosSub = new Map(); // `${id}:${tipo}` -> { situacao, itens, erro }

  const campoBusca = h('input', {
    type: 'search',
    placeholder: 'Buscar por nome, host, usuário, SO ou tag…',
    'aria-label': 'Buscar servidores',
    on: { input: () => { busca = txt(campoBusca.value).trim().toLowerCase(); desenhar(); } },
  });

  const selAmbiente = h('select', {
    'aria-label': 'Filtrar por ambiente',
    on: { change: () => { filtroAmbiente = selAmbiente.value; desenhar(); } },
  },
  h('option', { value: '' }, 'Todos os ambientes'),
  ...AMBIENTES.map((a) => h('option', { value: a }, ROTULO_AMBIENTE[a])));

  const selEstado = h('select', {
    'aria-label': 'Filtrar por estado',
    on: { change: () => { filtroEstado = selEstado.value; desenhar(); } },
  },
  h('option', { value: '' }, 'Todos os estados'),
  ...ESTADOS_CONEXAO.map((e) => h('option', { value: e }, ROTULO_ESTADO_SRV[e])));

  const corpo = h('div.srv-wrap');
  limpar(el, corpo);

  async function carregarSubpainel(srv, tipo) {
    const chave = `${srv.id}:${tipo}`;
    dadosSub.set(chave, { situacao: 'carregando', itens: [], erro: null });
    desenhar();
    try {
      const resp = tipo === 'tarefas'
        ? await apiSrv.listarTarefas(srv.id)
        : await apiSrv.listarTuneis(srv.id);
      const lista = tipo === 'tarefas' ? resp.dados.tarefas : resp.dados.tuneis;
      dadosSub.set(chave, { situacao: 'ok', itens: Array.isArray(lista) ? lista : [], erro: null });
    } catch (e) {
      dadosSub.set(chave, { situacao: 'erro', itens: [], erro: e });
    }
    desenhar();
  }

  function alternarSubpainel(srv, tipo) {
    if (subAberto.get(srv.id) === tipo) {
      subAberto.delete(srv.id);
      desenhar();
      return;
    }
    subAberto.set(srv.id, tipo);
    carregarSubpainel(srv, tipo);
  }

  async function acionarSonda(item, ehNo) {
    const id = txt(item.id || item.no);
    if (sondando.has(id)) return;
    sondando.add(id);
    desenhar();
    try {
      if (ehNo) {
        const { dados } = await (deps.apiNos || api).noEstado(id);
        const estNo = noEstadoDe(dados);
        if (estNo) {
          item.ultimo_estado = estNo;
          if (estNo.motor) item.versao_motor = estNo.motor;
          const lidoEm = estNo.carga && typeof estNo.carga.lido_em === 'string' && estNo.carga.lido_em.trim()
            ? estNo.carga.lido_em.trim()
            : new Date().toISOString();
          item.verificado_em = lidoEm;
          item.ultimo_sinal_em = lidoEm;
          const alvoEstado = Array.isArray(estado.nos) ? estado.nos.find((x) => x && x.no === id) : null;
          if (alvoEstado) alvoEstado.ultimo_estado = estNo;
        }
      } else {
        const { dados } = await apiSrv.sondar(id, { forcar: true });
        item.cache_hit = !!dados.cache_hit;
        item.cache_ttl_s = dados.cache_ttl_s;
        store.aplicarEventoSse('servidor.estado', {
          servidor_id: id,
          estado_conexao: dados.estado_conexao,
          rtt_ms: dados.rtt_ms,
          telemetria: dados.telemetria,
          verificado_em: dados.verificado_em,
        });
      }
      avisar('Sondagem concluída.');
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    } finally {
      sondando.delete(id);
      desenhar();
    }
  }

  async function acionarPausar(srv) {
    const proximo = srv.estado_conexao !== 'pausado';
    try {
      await apiSrv.atualizar(srv.id, { pausado: proximo, etag: srv.etag });
      avisar(proximo ? 'Servidor pausado.' : 'Servidor retomado.');
      await store.carregarPainel();
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async function acionarRemover(item, ehNo) {
    if (ehNo) {
      const ok = await confirmar({
        titulo: `Revogar nó ${revelarTexto(item.nome, item.no)}`,
        texto: 'Desconecta imediatamente o nó do Núcleo e revoga o pareamento atual.',
        rotuloOk: 'Revogar nó',
        perigo: true,
      });
      if (!ok) return;
      try {
        await (deps.apiNos || api).revogar(item.no || item.id);
        avisar('Nó revogado.');
        await store.carregarPainel();
      } catch (e) {
        avisar(mensagemAmigavel(e), true);
      }
      return;
    }

    const chkRevogar = h('input', { type: 'checkbox', checked: item.origem_chave === 'gerada_cofre' });
    const msgErro = h('p.erro-msg', { hidden: true, role: 'alert' });
    let dlg;
    const chaveRemover = chaveDaIntencao();
    const btConfirmar = botao('Remover (Nível 3)', { classe: 'perigo' }, async () => {
      btConfirmar.disabled = true;
      msgErro.hidden = true;
      try {
        const revogar_chave_cofre = !!chkRevogar.checked;
        await apiSrv.remover(item.id, { revogar_chave_cofre, chave: await chaveRemover(revogar_chave_cofre) });
        dlg.close();
        avisar('Servidor removido e sessões encerradas.');
        await store.carregarPainel();
      } catch (e) {
        msgErro.hidden = false;
        if (e instanceof ErroApi && e.status === 409 && e.codigo === 'servidor.em_uso_como_salto') {
          msgErro.textContent = 'Não é possível remover: outro servidor depende deste como bastion (409).';
        } else {
          msgErro.textContent = mensagemAmigavel(e);
        }
        btConfirmar.disabled = false;
      }
    });

    dlg = abrirDialogo({
      titulo: `Remover servidor ${revelarTexto(item.nome, item.id)}`,
      corpo: [
        h('p', 'Terminais SSH e túneis ativos neste servidor serão encerrados imediatamente (<= 2 s). A remoção exige confirmação Nível 3 em qualquer ambiente.'),
        item.origem_chave === 'gerada_cofre'
          ? h('label.srv-cab', chkRevogar, h('span', 'Revogar também a chave Ed25519 gerada no cofre'))
          : null,
        msgErro,
      ],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btConfirmar],
    });
  }

  async function acionarPararTarefa(srv, tf) {
    const ok = await confirmar({
      titulo: `Parar tarefa ${txt(tf.tarefa_id || tf.id)}`,
      texto: ambienteCritico(srv.ambiente)
        ? 'Servidor de PRODUÇÃO/BANCO: exige confirmação Nível 3 para interromper esta tarefa.'
        : 'Envia sinal de encerramento à tarefa remota.',
      rotuloOk: ambienteCritico(srv.ambiente) ? 'Parar (Nível 3)' : 'Parar tarefa',
      perigo: true,
    });
    if (!ok) return;
    try {
      await apiSrv.pararTarefa(srv.id, tf.tarefa_id || tf.id, { nivel3: ambienteCritico(srv.ambiente) });
      avisar('Sinal de parada enviado.');
      await carregarSubpainel(srv, 'tarefas');
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async function acionarEncerrarTunel(srv, tn) {
    const ok = await confirmar({
      titulo: `Encerrar túnel ${txt(tn.tunel_id || tn.id)}`,
      texto: 'Conexões locais usando este túnel serão interrompidas imediatamente.',
      rotuloOk: 'Encerrar túnel',
      perigo: true,
    });
    if (!ok) return;
    try {
      const { dados } = await apiSrv.encerrarTunel(srv.id, tn.tunel_id || tn.id);
      const { texto, erro } = avisoEncerrarTunel(dados);
      avisar(texto, erro);
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
    // Em todo resultado (inclusive falha), a lista volta do servidor.
    await carregarSubpainel(srv, 'tuneis');
  }

  function renderSubpainel(srv) {
    const tipo = subAberto.get(srv.id);
    if (!tipo) return null;
    const estadoSub = dadosSub.get(`${srv.id}:${tipo}`) || { situacao: 'carregando', itens: [], erro: null };
    const box = h('div.srv-subpainel');

    if (tipo === 'tarefas') {
      const cab = h('div.srv-cab',
        h('strong', 'Tarefas persistentes'),
        botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => carregarSubpainel(srv, 'tarefas')),
      );
      if (estadoSub.situacao === 'carregando') {
        limpar(box, cab, h('progress.srv-prog', { 'aria-label': 'Carregando tarefas' }));
        return box;
      }
      if (estadoSub.situacao === 'erro') {
        limpar(box, cab, h('div.faixa.erro', mensagemAmigavel(estadoSub.erro)));
        return box;
      }
      if (!estadoSub.itens.length) {
        limpar(box, cab, h('p.apoio', 'Nenhuma tarefa persistente registrada.'));
        return box;
      }
      const niv = srv.permissao_efetiva || (souAdmin() ? 'operar' : 'nenhum');
      const podeParar = ehPessoa() && niv !== 'somente_leitura' && niv !== 'nenhum';
      const linhas = estadoSub.itens.map((tf) => {
        const est = txt(tf.estado, 'desconhecida');
        const av = tf.funcionario_id ? criarAvatar(txt(tf.funcionario_id), est === 'rodando' ? 'rodando' : 'ocioso', 'p') : null;
        return h('div.srv-linha-item',
          h('div.srv-card-meta',
            h('span.mono', txt(tf.tarefa_id || tf.id)),
            h('span.selo', { classe: est === 'erro' ? 'erro' : est === 'desconhecida' ? 'vez' : '' }, ROTULO_TAREFA[est] || est),
            av,
            revelarSpan('mono', tf.comando || tf.descricao, '(sem descrição)'),
            tf.duracao_s !== undefined ? h('span.num', `${Math.round(Number(tf.duracao_s))} s`) : null,
            tf.codigo_saida !== undefined && tf.codigo_saida !== null ? h('span.mono', `exit ${tf.codigo_saida}`) : null,
          ),
          h('div.srv-card-acoes',
            tf.sessao && deps.aoAbrirConversa
              ? botao('Abrir conversa', { classe: 'fantasma pequeno' }, () => deps.aoAbrirConversa(tf.sessao))
              : null,
            podeParar && est === 'rodando'
              ? botao('Parar tarefa', { classe: 'perigo pequeno', icone: 'parar' }, () => acionarPararTarefa(srv, tf))
              : null,
          ),
        );
      });
      limpar(box, cab, ...linhas);
      return box;
    }

    // Túneis (W-151 #2 + R2-4)
    const permiteTcp = !!(store.estado.capacidades && store.estado.capacidades.tunel_tcp_loopback);
    const bloqueado = servidorBloqueado(srv.estado_conexao) || srv.estado_conexao === 'offline';
    const cab = h('div.srv-cab',
      h('strong', 'Túneis SSH'),
      h('div.srv-card-acoes',
        botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => carregarSubpainel(srv, 'tuneis')),
        ehPessoa() && deps.aoAbrirModal
          ? botao('Novo túnel', {
            classe: 'primario pequeno',
            icone: 'novo',
            disabled: bloqueado,
            title: bloqueado ? 'Servidor indisponível para abrir túnel.' : 'Abrir túnel SSH controlado',
          }, () => deps.aoAbrirModal('tunel', srv, { permiteTcp, aoConcluir: () => carregarSubpainel(srv, 'tuneis') }))
          : null,
      ),
    );
    if (estadoSub.situacao === 'carregando') {
      limpar(box, cab, h('progress.srv-prog', { 'aria-label': 'Carregando túneis' }));
      return box;
    }
    if (estadoSub.situacao === 'erro') {
      limpar(box, cab, h('div.faixa.erro', mensagemAmigavel(estadoSub.erro)));
      return box;
    }
    if (!estadoSub.itens.length) {
      limpar(box, cab, h('p.apoio', 'Nenhum túnel ativo neste servidor.'));
      return box;
    }
    const linhas = estadoSub.itens.map((tn) => {
      const est = txt(tn.estado, 'encerrado');
      const tipoBind = tn.tipo_bind === 'tcp_loopback' ? 'tcp_loopback' : 'uds';
      const localTexto = tipoBind === 'tcp_loopback'
        ? `127.0.0.1:${txt(tn.porta_local, '0')}`
        : txt(tn.caminho_soquete_local, '(soquete 0600)');
      return h('div.srv-linha-item',
        h('div.srv-card-meta',
          h('span.mono', txt(tn.tunel_id || tn.id)),
          h('span.selo', { classe: est === 'erro' ? 'erro' : est === 'expirado' ? 'vez' : '' }, ROTULO_TUNEL[est] || est),
          h('span.selo', ROTULO_TIPO_BIND[tipoBind]),
          revelarSpan('mono', localTexto),
          h('span', '→'),
          revelarSpan('mono', `${txt(tn.host_remoto)}:${txt(tn.porta_remota)}`),
          tn.expira_em ? h('span.num', prazo(tn.expira_em)) : null,
          tn.ttl_s ? h('span.num', `TTL ${tn.ttl_s} s`) : null,
        ),
        h('div.srv-card-acoes',
          tipoBind === 'uds' && tn.caminho_soquete_local
            ? botao('Copiar caminho', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
              const ok = await copiarTextoSeguro(tn.caminho_soquete_local);
              avisar(ok ? 'Caminho do soquete copiado.' : 'Não foi possível copiar.', !ok);
            })
            : null,
          ehPessoa() && (est === 'ativo' || est === 'reconectando')
            ? botao('Encerrar túnel', { classe: 'perigo pequeno' }, () => acionarEncerrarTunel(srv, tn))
            : null,
        ),
      );
    });
    limpar(box, cab, ...linhas);
    return box;
  }

  function renderCartao(item, ehNo) {
    if (ehNo && !souDonoOuAutorizado(item)) {
      return h('article.srv-card', { 'data-servidor-id': txt(item.no || item.id) },
        h('div.srv-card-cab',
          h('span.led.estado-desconectado'),
          revelarSpan('', item.nome || item.no, 'Nó restrito'),
          h('span.selo', 'Nó do Núcleo · restrito (S-22)'),
        ),
      );
    }

    const id = txt(item.id || item.no);
    const est = txt(item.estado_conexao, 'offline');
    const bloqueado = !ehNo && servidorBloqueado(est);
    const online = est === 'online' || est === 'conectado' || est === 'degradado';
    const critico = !ehNo && ambienteCritico(item.ambiente);
    const admin = podeGerirServidores();
    const niv = item.permissao_efetiva || (admin ? 'operar' : 'nenhum');
    const rtt = Number.isFinite(Number(item.rtt_ms)) && online ? `${Math.round(Number(item.rtt_ms))} ms` : '—';

    const transpRotulo = ehNo
      ? 'Nó do Núcleo'
      : (item.transporte === 'no_ponte' && item.no_ponte_nome
        ? `Via Nó (${txt(item.no_ponte_nome)})`
        : (ROTULO_TRANSPORTE[item.transporte] || 'SSH'));

    const badgeAmb = !ehNo && item.ambiente
      ? h('span', {
        classe: item.ambiente === 'producao' ? 'selo srv-amb-prod' : item.ambiente === 'banco' ? 'selo srv-amb-banco' : 'selo',
      }, ROTULO_AMBIENTE[item.ambiente] || txt(item.ambiente))
      : null;

    const badgeAcessoLivre = !ehNo && item.acesso_livre_agentes
      ? h('span.selo.ok', { title: 'VPS gerida pelos agentes: operação SSH sem aprovação por comando' }, 'Acesso livre')
      : null;

    const cab = h('div.srv-card-cab',
      h(`span.led.${classeLed(est)}`, { title: ROTULO_ESTADO_SRV[est] || est }),
      h('strong', revelarSpan('', item.nome || id, 'Servidor')),
      h('span.selo', transpRotulo),
      badgeAmb,
      badgeAcessoLivre,
      h('span.selo', ROTULO_ESTADO_SRV[est] || est),
      h('span.srv-rtt', rtt),
      h('span.apoio', rotuloSonda(item, ehNo)),
    );

    const seloRoot = !ehNo && item.usuario_remoto === 'root'
      ? h('span.selo.srv-selo-root', {
        title: 'Conectado como root. Recomendação: para inspeção somente leitura, prefira um usuário dedicado sem privilégios.',
      }, 'root')
      : null;

    const versaoNo = item.versao_motor || (item.ultimo_estado && item.ultimo_estado.motor);
    const meta = h('div.srv-card-meta',
      !ehNo
        ? revelarSpan('mono', `${txt(item.usuario_remoto)}@${txt(item.host)}:${txt(item.porta, '22')}`)
        : revelarSpan('mono', `nó ${txt(item.no || id)}${versaoNo ? ` · ${txt(versaoNo)}` : ''}`),
      seloRoot,
      item.pasta_padrao && item.pasta_padrao !== '/' ? revelarSpan('mono', item.pasta_padrao) : null,
    );

    const desc = !ehNo && txt(item.descricao).trim()
      ? h('p.srv-desc', revelarSpan('', txt(item.descricao).trim()))
      : null;

    const tagsArr = !ehNo && Array.isArray(item.tags)
      ? item.tags.filter((t) => { const s = txt(t).trim(); return s && s !== 'acesso-livre-agentes'; }).slice(0, 6)
      : [];
    const blocoTags = tagsArr.length > 0
      ? h('div.srv-tags', ...tagsArr.map((t) => h('span.srv-tag', revelarSpan('', txt(t).trim()))))
      : null;

    const avisoRo = (desc || blocoTags) ? h('div.srv-info-extra', desc, blocoTags) : null;

    // Telemetria real normalizada (suporta campos canônicos do backend, legado e carga de Nó do Núcleo)
    let blocoTel;
    const telBruta = item.telemetria || (ehNo ? telemetriaDoNo(item) : null);
    const telN = !bloqueado ? normalizarTelemetria(telBruta) : null;
    if (sondando.has(id)) {
      blocoTel = h('div.srv-tel-item',
        h('span.apoio', 'Sondando telemetria em tempo real…'),
        h('progress.srv-prog', { 'aria-label': 'Sondando servidor' }),
      );
    } else if (telN) {
      const linhaSo = (telN.so || telN.cpus || telN.uptime)
        ? h('div.srv-tel-meta',
          telN.so ? revelarSpan('mono', telN.so) : null,
          telN.cpus ? h('span.num', `${telN.cpus} vCPU`) : null,
          telN.uptime ? h('span.num', `up ${telN.uptime}`) : null,
        )
        : null;
      const barraCpu = telN.cpuVal !== null
        ? barraTelemetria('CPU', telN.cpuVal, 100, `${Math.round(telN.cpuVal)}%`, telN.loadTexto || undefined)
        : (telN.load1 !== null
          ? barraTelemetria(
            'Carga',
            telN.load1,
            telN.cpus || 1,
            `${telN.load1.toFixed(2)} / ${telN.cpus || 1} vCPU`,
            telN.loadTexto || undefined,
          )
          : null);
      const barras = h('div.srv-tel',
        barraCpu,
        telN.ram ? barraTelemetria('RAM', telN.ram.usado, telN.ram.total, telN.ram.texto) : null,
        telN.disco ? barraTelemetria('Disco /', telN.disco.usado, telN.disco.total, telN.disco.texto) : null,
      );
      blocoTel = h('div.srv-tel-bloco', linhaSo, barras);
    } else {
      const motivoIndisp = est === 'chave_alterada'
        ? 'Telemetria bloqueada: chave criptográfica do servidor alterada.'
        : est === 'aguardando_host_key'
          ? 'Telemetria bloqueada até confirmar a impressão digital SHA-256.'
          : est === 'pausado'
            ? 'Servidor pausado.'
            : ehNo && !online
              ? (est === 'revogado' ? 'Nó revogado.' : est === 'versao_incompativel' ? 'Versão do motor incompatível.' : 'Nó desconectado.')
              : 'Telemetria indisponível — clique em Sondar.';
      blocoTel = h('p.apoio', motivoIndisp);
    }

    // Contadores vivos + pilha de avatares (W-144 #3)
    const sessoes = Array.isArray(item.sessoes_lista) ? item.sessoes_lista.slice(0, 4) : [];
    const pilhaAv = sessoes.map((cs) => {
      const av = criarAvatar(txt(cs.funcionario_id || cs.agente || cs.id), cs.estado === 'rodando' ? 'rodando' : 'ocioso', 'p');
      if (cs.estado === 'rodando') av.classList.add('ag-ativo');
      return av;
    });

    const contadores = h('div.srv-contadores',
      !ehNo ? botao(`${Number(item.terminais_ativos) || 0} terminais`, { classe: 'fantasma pequeno num' }, () => {
        if (deps.aoAbrirTerminal && online && !bloqueado) deps.aoAbrirTerminal(item, {});
      }) : null,
      !ehNo ? botao(`${Number(item.tarefas_ativas) || 0} tarefas`, { classe: 'fantasma pequeno num' }, () => alternarSubpainel(item, 'tarefas')) : null,
      !ehNo ? botao(`${Number(item.tuneis_ativos) || 0} túneis`, { classe: 'fantasma pequeno num' }, () => alternarSubpainel(item, 'tuneis')) : null,
      h('span.num', `${Number(item.sessoes_ativas) || 0} agentes`),
      ...pilhaAv,
    );

    // 8 ações 1-clique (W-144 #4)
    const podeTerm = !ehNo && ehPessoa() && online && !bloqueado && (niv === 'operar' || niv === 'operar_com_aprovacao') && (!critico || admin);
    const podeArq = ehPessoa() && online && !bloqueado && (ehNo || niv !== 'nenhum');
    const podeConv = ehPessoa() && online && !bloqueado;
    const podeSondar = !sondando.has(id) && !bloqueado && (ehNo ? online : niv !== 'nenhum');

    const acoes = h('div.srv-card-acoes',
      !ehNo ? botao('Terminal', {
        classe: 'primario pequeno',
        icone: 'terminal',
        disabled: !podeTerm,
        title: podeTerm ? 'Abrir terminal SSH (Alt+Clique abre dividido)' : (critico && !admin ? 'Exige administrador + Nível 3 em produção/banco.' : 'Terminal indisponível neste estado.'),
      }, (e) => { if (deps.aoAbrirTerminal) deps.aoAbrirTerminal(item, { split: !!e.altKey }); }) : null,
      botao('Arquivos', {
        classe: 'fantasma pequeno',
        icone: 'pasta',
        disabled: !podeArq,
      }, () => { if (deps.aoAbrirSftp) deps.aoAbrirSftp(item, { ehNo }); }),
      botao('Nova conversa', {
        classe: 'fantasma pequeno',
        icone: 'conversas',
        disabled: !podeConv,
      }, () => { if (deps.aoNovaConversa) deps.aoNovaConversa(item, { ehNo }); }),
      botao('Sondar', {
        classe: 'fantasma pequeno',
        icone: 'recarregar',
        disabled: !podeSondar,
        title: ehNo && !online ? 'Indisponível enquanto o nó estiver desconectado.' : undefined,
      }, () => acionarSonda(item, ehNo)),
      // Ação #5: Rede EXCLUSIVAMENTE para Nó do Núcleo com tem_ajudante_rede === true
      ehNo && item.tem_ajudante_rede === true
        ? botao('Rede', { classe: 'fantasma pequeno', icone: 'globo' }, () => { if (deps.aoAbrirRede) deps.aoAbrirRede(item); })
        : null,
      // : detalhe do nó (sessões, autorizados, revogar, versão) na tela de pareamento
      ehNo && deps.aoDetalheNo
        ? botao('Detalhe', { classe: 'fantasma pequeno', 'data-acao': 'detalhe-no' }, () => deps.aoDetalheNo(item))
        : null,
      // Ação #6: Permissões
      !ehNo && deps.aoAbrirModal
        ? botao('Permissões', { classe: 'fantasma pequeno', icone: 'equipe' }, () => deps.aoAbrirModal('permissoes', item))
        : null,
      // Ação #7: Chave & Host Key
      deps.aoAbrirModal
        ? botao('Chave & Host Key', {
          classe: est === 'chave_alterada' ? 'perigo pequeno' : 'fantasma pequeno',
          icone: 'cadeado',
        }, () => deps.aoAbrirModal(est === 'chave_alterada' ? 'chave_alterada' : 'chave', item, { ehNo }))
        : null,
      // Complementares: Editar, Pausar/Retomar
      !ehNo && admin && deps.aoAbrirModal
        ? botao('Editar', { classe: 'fantasma pequeno', icone: 'editar' }, () => deps.aoAbrirModal('editar', item))
        : null,
      !ehNo && admin
        ? botao(est === 'pausado' ? 'Retomar' : 'Pausar', { classe: 'fantasma pequeno' }, () => acionarPausar(item))
        : null,
      // Ação #8: Remover (sempre N3 para SSH)
      admin || (ehNo && souDonoOuAutorizado(item))
        ? botao('Remover', { classe: 'perigo pequeno', icone: 'lixeira' }, () => acionarRemover(item, ehNo))
        : null,
    );

    return h('article', {
      classe: bloqueado ? 'srv-card bloqueado' : 'srv-card',
      'data-servidor-id': id,
    }, cab, meta, avisoRo, blocoTel, contadores, acoes, !ehNo ? renderSubpainel(item) : null);
  }

  function casaFiltros(item, ehNo) {
    if (categoria === 'ssh' && ehNo) return false;
    if (categoria === 'nos' && !ehNo) return false;
    if (filtroAmbiente && (ehNo || item.ambiente !== filtroAmbiente)) return false;
    if (filtroEstado && item.estado_conexao !== filtroEstado) return false;
    if (!busca) return true;
    const alvo = [
      item.nome, item.slug, item.host, item.usuario_remoto, item.no,
      item.telemetria && item.telemetria.so,
      ...(Array.isArray(item.tags) ? item.tags : []),
    ].map((x) => txt(x).toLowerCase()).join(' ');
    return alvo.includes(busca);
  }

  function desenhar() {
    const st = store.estado;
    const t = st.totais || {};
    const admin = podeGerirServidores();

    const cab = h('div.srv-cab',
      h(deps.embutido ? 'h2' : 'h1', 'Servidores'),
      h('div.srv-card-acoes',
        admin && deps.aoAbrirModal
          ? botao('Importar do SSH local', { classe: 'fantasma', icone: 'subir' }, () => deps.aoAbrirModal('importar'))
          : null,
        ehPessoa() && deps.aoAbrirModal
          ? botao('Conectar servidor', { classe: 'primario', icone: 'novo' }, () => deps.aoAbrirModal('conectar'))
          : null,
      ),
    );

    // Faixa de resumo (W-143 #2)
    const resumo = h('div.srv-resumo',
      h('div.srv-resumo-item', h('span.apoio', 'Servidores online'), h('span.srv-resumo-num', `${Number(t.online) || 0} de ${Number(t.total) || 0}`)),
      Number(t.degradados) > 0 ? h('div.srv-resumo-item', h('span.apoio', 'Degradados'), h('span.srv-resumo-num', String(t.degradados))) : null,
      Number(t.offline) > 0 ? h('div.srv-resumo-item', h('span.apoio', 'Offline'), h('span.srv-resumo-num', String(t.offline))) : null,
      Number(t.chave_alterada) > 0
        ? h('button.srv-resumo-item.critico', {
          type: 'button',
          on: { click: () => { filtroEstado = 'chave_alterada'; selEstado.value = 'chave_alterada'; desenhar(); } },
        }, h('span', 'Chave alterada'), h('span.srv-resumo-num', String(t.chave_alterada)))
        : null,
      h('div.srv-resumo-item', h('span.apoio', 'Terminais ativos'), h('span.srv-resumo-num', String(Number(t.terminais_ativos) || 0))),
      h('div.srv-resumo-item', h('span.apoio', 'Agentes/sessões'), h('span.srv-resumo-num', String(Number(t.sessoes_ativas) || 0))),
    );

    // Alerta global de chave_alterada acima de qualquer filtro (W-143 #3, M-73)
    const criticos = st.servidores_ssh.filter((s) => s.estado_conexao === 'chave_alterada');
    const nomesCriticos = criticos.flatMap((c, idx) => (idx > 0 ? [', ', revelarSpan('', c.nome || c.id)] : [revelarSpan('', c.nome || c.id)]));
    const faixaCritica = criticos.length
      ? h('div.srv-alerta-critico', { role: 'alert' },
        h('span', 'Chave do servidor alterada em ', ...nomesCriticos, '. Operações bloqueadas até reconfirmação Nível 3.'),
        deps.aoAbrirModal
          ? botao('Investigar e reconfirmar chave', { classe: 'perigo' }, () => deps.aoAbrirModal('chave_alterada', criticos[0]))
          : null,
      )
      : null;

    // Pendências aguardando_host_key (W-143 #3, M-73)
    const pendentes = st.servidores_ssh.filter((s) => s.estado_conexao === 'aguardando_host_key');
    const faixaPend = pendentes.length
      ? h('div.faixa.vez', { role: 'status' },
        h('span', `${pendentes.length} servidor(es) aguardando confirmação da impressão digital SHA-256: `),
        ...pendentes.map((p) => (deps.aoAbrirModal
          ? h('button.botao.fantasma.pequeno', {
            type: 'button',
            on: { click: () => deps.aoAbrirModal('chave', p) },
          }, 'Verificar ', revelarSpan('', p.nome || p.id))
          : revelarSpan('mono', p.nome || p.id))),
      )
      : null;

    // Filtros (W-143 #4)
    const botsCat = [['todos', 'Todos'], ['ssh', 'Servidores SSH'], ['nos', 'Nós do Núcleo']].map(([v, r]) => botao(r, {
      classe: categoria === v ? 'primario pequeno' : 'fantasma pequeno',
    }, () => { categoria = v; desenhar(); }));
    const barraFiltros = h('div.srv-filtros', campoBusca, ...botsCat, selAmbiente, selEstado);

    // Conteúdo principal (carregando / erro / vazio / lista)
    let conteudo;
    if (st.situacao === 'carregando' && !st.servidores_ssh.length && !st.nos.length) {
      conteudo = h('div.srv-card', h('p.apoio', 'Carregando servidores conectados…'), h('progress.srv-prog', { 'aria-label': 'Carregando servidores' }));
    } else if (st.situacao === 'erro') {
      conteudo = h('div.faixa.erro', { role: 'alert' },
        h('span', mensagemAmigavel(st.erro)),
        botao('Tentar novamente', { classe: 'fantasma pequeno' }, () => store.carregarPainel()),
      );
    } else if (!st.servidores_ssh.length && !st.nos.length) {
      conteudo = h('div.srv-card',
        h('h2', 'Nenhum servidor conectado'),
        h('p.apoio', 'Conecte servidores remotos via SSH ou pareie um Nó do Núcleo para operar terminais, arquivos SFTP, tarefas e agentes em tempo real.'),
        h('div.srv-card-acoes',
          ehPessoa() && deps.aoAbrirModal ? botao('Conectar servidor', { classe: 'primario', icone: 'novo' }, () => deps.aoAbrirModal('conectar')) : null,
          admin && deps.aoAbrirModal ? botao('Importar do SSH local', { classe: 'fantasma', icone: 'subir' }, () => deps.aoAbrirModal('importar')) : null,
        ),
      );
    } else {
      const listaSsh = st.servidores_ssh.filter((s) => casaFiltros(s, false)).map((s) => renderCartao(s, false));
      const listaNos = st.nos.filter((n) => casaFiltros(n, true)).map((n) => renderCartao(n, true));
      const todos = [...listaSsh, ...listaNos];
      conteudo = todos.length
        ? h('div.srv-lista', ...todos)
        : h('p.apoio', 'Nenhum servidor corresponde aos filtros selecionados.');
    }

    limpar(corpo, cab, resumo, faixaCritica, faixaPend, barraFiltros, conteudo);
  }

  const desassinar = store.assinar(desenhar);
  desenhar();

  return {
    atualizar: desenhar,
    abrirSubpainel: (srv, tipo) => { subAberto.set(srv.id, tipo); carregarSubpainel(srv, tipo); },
    recarregar: (filtros) => store.carregarPainel(filtros),
    destruir() { desassinar(); },
  };
}
