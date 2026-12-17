// Sub-vista lazy Conexões > Proxies (migração 112 + /api/v1/conexoes/proxies).
// Regras invioláveis: 0 B na Faixa 1, DOM exclusivo via createElement/textContent, texto externo via seguro().

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin, emitir } from '../estado.js';
import { avisar, abrirDialogo } from '../dialogos.js';
import { esqueleto } from '../vistas.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, lista, obj, enc, ler, mudar, textoErro, vazioN4,
  cabSecao, resumoTopo, seloEstado, tabela, seletor, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto,
} from './n4t-comum.js';

const BASE = '/api/v1/conexoes/proxies';
const PROTOCOLOS = [['socks5h', 'SOCKS5H (DNS remoto)'], ['socks5', 'SOCKS5'], ['http', 'HTTP'], ['https', 'HTTPS']];
const ORIGENS = [['manual', 'Manual'], ['vps', 'VPS'], ['provedor', 'Provedor'], ['warp', 'WARP'], ['no_pc', 'Nó PC']];

const souPessoa = () => !!estado.eu && estado.eu.tipo_ator === 'pessoa';
const souAdminPessoa = () => souAdmin() && souPessoa();

let cssProxiesCarregado = false;
function carregarCssProxies() {
  carregarCssN4();
  if (cssProxiesCarregado || typeof document === 'undefined' || !document.head) return;
  cssProxiesCarregado = true;
  if (document.getElementById('css-lazy-proxies')) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-proxies';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/proxies.css', import.meta.url).href;
  document.head.append(link);
}

/**
 * Parseia uma URL de proxy colada (`protocolo://[usuario[:senha]@]host:porta`) para
 * autopreencher o formulário sem depender de parser específico de navegador.
 */
export function parsearAtalhoProxy(bruta) {
  const s = txt(bruta).trim();
  if (!s || !s.includes('://')) return null;
  const idxEsq = s.indexOf('://');
  const esquema = s.slice(0, idxEsq).toLowerCase();
  if (!['socks5h', 'socks5', 'http', 'https'].includes(esquema)) return null;
  const semCaminho = s.slice(idxEsq + 3).split(/[/?#]/)[0] || '';
  if (!semCaminho) return null;
  const idxArroba = semCaminho.lastIndexOf('@');
  let usuario = '';
  let senha = '';
  let hostPorta = semCaminho;
  if (idxArroba >= 0) {
    const auth = semCaminho.slice(0, idxArroba);
    hostPorta = semCaminho.slice(idxArroba + 1);
    const idxDois = auth.indexOf(':');
    if (idxDois >= 0) {
      usuario = auth.slice(0, idxDois);
      senha = auth.slice(idxDois + 1);
    } else {
      usuario = auth;
    }
  }
  let host = '';
  let portaStr = '';
  if (hostPorta.startsWith('[')) {
    const fecha = hostPorta.indexOf(']');
    if (fecha < 0) return null;
    host = hostPorta.slice(1, fecha);
    if (!hostPorta.slice(fecha + 1).startsWith(':')) return null;
    portaStr = hostPorta.slice(fecha + 2);
  } else {
    const idxP = hostPorta.lastIndexOf(':');
    if (idxP <= 0) return null;
    host = hostPorta.slice(0, idxP);
    portaStr = hostPorta.slice(idxP + 1);
  }
  const porta = Number.parseInt(portaStr, 10);
  if (!host || !Number.isInteger(porta) || porta < 1 || porta > 65535) return null;
  return { protocolo: esquema, host: host.toLowerCase(), porta, usuario, senha };
}

function seloTexto(texto, classeExtra = '') {
  return h(`span.selo${classeExtra ? '.' + classeExtra : ''}`, texto);
}

export function montarPainelProxies(raiz) {
  carregarCssProxies();
  const wrap = h('div.px-wrap', { 'data-painel-proxies': '1' });
  raiz.replaceChildren(wrap);

  let destruido = false;
  let ctl = null;
  let situacao = 'inicial';
  let erroAtual = null;
  let dados = null;
  let testandoTodos = false;
  const testando = new Set();

  async function carregar() {
    if (destruido) return;
    if (ctl) ctl.abort();
    const ac = typeof AbortController === 'function' ? new AbortController() : null;
    ctl = ac;
    if (situacao === 'inicial') {
      situacao = 'carregando';
      desenhar();
    }
    try {
      const r = await ler(BASE, ac ? ac.signal : undefined);
      if (destruido || ctl !== ac) return;
      dados = obj(r.dados);
      erroAtual = null;
      situacao = 'pronto';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (destruido || ctl !== ac) return;
      erroAtual = e;
      situacao = 'erro';
    } finally {
      if (ctl === ac) ctl = null;
    }
    desenhar();
  }

  async function testarUm(p) {
    const id = txt(p.id);
    if (!id || testando.has(id)) return;
    testando.add(id);
    desenhar();
    try {
      const r = await mudar('POST', `${BASE}/${enc(id)}/testar`, {});
      const res = obj(obj(r.dados).resultado);
      avisar(
        res.ok
          ? `${txt(p.slug)}: conectado (${txt(res.ip_saida, 'sem IP')}, ${num(res.latencia_ms)} ms).`
          : `${txt(p.slug)}: ${txt(res.erro, 'falhou na sonda')}.`,
        !res.ok,
      );
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    } finally {
      testando.delete(id);
      desenhar();
    }
  }

  async function testarTodos() {
    if (testandoTodos) return;
    testandoTodos = true;
    desenhar();
    try {
      const r = await mudar('POST', `${BASE}/testar-todos`, {});
      const listaRes = lista(obj(r.dados).resultados);
      const okN = listaRes.filter((x) => x.ok).length;
      avisar(`Sonda concluída: ${okN} de ${listaRes.length} conectada(s).`, okN < listaRes.length && listaRes.length > 0);
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    } finally {
      testandoTodos = false;
      desenhar();
    }
  }

  async function patchProxy(p, corpo, msgOk) {
    try {
      await mudar('PATCH', `${BASE}/${enc(p.id)}`, corpo);
      if (msgOk) avisar(msgOk);
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  async function removerProxy(p) {
    const ok = await confirmarDestrutivo({
      titulo: `Remover ${txt(p.nome, txt(p.slug))}?`,
      texto: 'Agentes deixarão de usar este proxy imediatamente e túneis ativos dele serão fechados.',
      rotuloOk: 'Remover proxy',
    });
    if (!ok) return;
    try {
      await mudar('DELETE', `${BASE}/${enc(p.id)}`, {});
      avisar('Proxy removido.');
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  async function fecharTunel(t) {
    try {
      await mudar('DELETE', `${BASE}/tuneis/${enc(t.tunel_id)}`, {});
      avisar('Túnel encerrado.');
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  function abrirModalProxy(existente = null) {
    const editando = !!existente;
    const atalhoInp = !editando
      ? h('input.campo', {
        type: 'text', autocomplete: 'off', spellcheck: 'false',
        placeholder: 'socks5h://<usuario>:<senha>@198.51.100.10:1080',
        'aria-label': 'Colar URL do proxy', 'data-campo': 'proxy-url-atalho',
      })
      : null;
    const nomeInp = h('input.campo', {
      type: 'text', maxlength: '80', autocomplete: 'off',
      value: txt(existente && existente.nome),
      placeholder: 'Ex.: Oracle SP (farm-a1)',
      'aria-label': 'Nome do proxy', 'data-campo': 'proxy-nome',
    });
    const slugInp = !editando
      ? h('input.campo', {
        type: 'text', maxlength: '48', autocomplete: 'off', spellcheck: 'false',
        placeholder: 'Opcional (ex.: farm-a1-br)',
        'aria-label': 'Slug do proxy', 'data-campo': 'proxy-slug',
      })
      : null;
    const protoSel = seletor('Protocolo', PROTOCOLOS, txt(existente && existente.protocolo, 'socks5h'), {
      'data-campo': 'proxy-protocolo',
    });
    const origemSel = seletor('Origem', ORIGENS, txt(existente && existente.origem, 'manual'), {
      'data-campo': 'proxy-origem',
    });
    const hostInp = h('input.campo', {
      type: 'text', maxlength: '253', autocomplete: 'off', spellcheck: 'false',
      value: txt(existente && existente.host),
      placeholder: '198.51.100.10 ou proxy.exemplo.com',
      'aria-label': 'Host do proxy', 'data-campo': 'proxy-host',
    });
    const portaInp = h('input.campo', {
      type: 'number', min: '1', max: '65535',
      value: existente && existente.porta ? String(existente.porta) : '1080',
      'aria-label': 'Porta do proxy', 'data-campo': 'proxy-porta',
    });
    const usuarioInp = h('input.campo', {
      type: 'text', maxlength: '128', autocomplete: 'off', spellcheck: 'false',
      value: txt(existente && existente.usuario),
      placeholder: 'Opcional',
      'aria-label': 'Usuário do proxy', 'data-campo': 'proxy-usuario',
    });
    const senhaCampo = campoSegredo(
      editando ? 'Nova senha (deixe vazio para manter)' : 'Senha (opcional, vai cifrada ao cofre)',
      'proxy-senha',
    );
    const paisInp = h('input.campo', {
      type: 'text', maxlength: '2', autocomplete: 'off', spellcheck: 'false',
      value: txt(existente && existente.pais),
      placeholder: 'BR, US…',
      'aria-label': 'País ISO-2', 'data-campo': 'proxy-pais',
    });
    const regiaoInp = h('input.campo', {
      type: 'text', maxlength: '80', autocomplete: 'off',
      value: txt(existente && existente.regiao),
      placeholder: 'Ex.: São Paulo · Oracle',
      'aria-label': 'Região ou provedor', 'data-campo': 'proxy-regiao',
    });
    const notasInp = h('input.campo', {
      type: 'text', maxlength: '400', autocomplete: 'off',
      value: txt(existente && existente.notas),
      placeholder: 'Observação curta',
      'aria-label': 'Notas', 'data-campo': 'proxy-notas',
    });
    const chkAgentes = h('input', {
      type: 'checkbox',
      checked: !existente || existente.permitir_agentes !== false ? true : undefined,
      'data-campo': 'proxy-agentes',
    });
    const chkPadrao = h('input', {
      type: 'checkbox',
      checked: existente && existente.padrao ? true : undefined,
      'data-campo': 'proxy-padrao',
    });
    const chkTestar = !editando
      ? h('input', { type: 'checkbox', checked: true, 'data-campo': 'proxy-testar-agora' })
      : null;

    if (atalhoInp) {
      atalhoInp.addEventListener('input', () => {
        const p = parsearAtalhoProxy(atalhoInp.value);
        if (!p) return;
        protoSel.value = p.protocolo;
        hostInp.value = p.host;
        portaInp.value = String(p.porta);
        if (p.usuario) usuarioInp.value = p.usuario;
        if (p.senha) senhaCampo.input.value = p.senha;
      });
    }

    dialogoForm({
      titulo: editando ? `Editar ${txt(existente.nome)}` : 'Adicionar proxy conectado',
      rotuloOk: editando ? 'Salvar alterações' : 'Salvar proxy',
      corpo: [
        atalhoInp ? h('label.rotulo', 'Colar URL completa (preenche os campos)', atalhoInp) : null,
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'Nome', nomeInp),
          slugInp ? h('label.rotulo', 'Slug', slugInp) : null),
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'Protocolo', protoSel),
          h('label.rotulo', 'Origem', origemSel)),
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'Host', hostInp),
          h('label.rotulo', 'Porta', portaInp)),
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'Usuário', usuarioInp),
          senhaCampo.el),
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'País (2 letras)', paisInp),
          h('label.rotulo', 'Região / Provedor', regiaoInp)),
        h('label.rotulo', 'Notas', notasInp),
        h('label.n4t-check', chkAgentes, h('span', 'Agentes podem usar este proxy (via orq_proxies)')),
        h('label.n4t-check', chkPadrao, h('span', 'Definir como proxy padrão dos agentes')),
        chkTestar ? h('label.n4t-check', chkTestar, h('span', 'Testar conexão e IP de saída ao salvar')) : null,
      ],
      enviar: async () => {
        const nome = nomeInp.value.trim();
        const host = hostInp.value.trim();
        const porta = Number.parseInt(portaInp.value, 10);
        const senha = senhaCampo.lerEZerar();
        if (!nome) throw 'Informe o nome do proxy.';
        if (!host) throw 'Informe o host ou IP do proxy.';
        if (!Number.isInteger(porta) || porta < 1 || porta > 65535) throw 'Porta inválida (1..65535).';

        const corpo = {
          nome,
          protocolo: protoSel.value,
          origem: origemSel.value,
          host,
          porta,
          usuario: usuarioInp.value.trim(),
          pais: paisInp.value.trim().toUpperCase(),
          regiao: regiaoInp.value.trim(),
          notas: notasInp.value.trim(),
          permitir_agentes: !!chkAgentes.checked,
          padrao: !!chkPadrao.checked,
        };
        if (senha) corpo.senha = senha;
        if (!editando) {
          if (slugInp && slugInp.value.trim()) corpo.slug = slugInp.value.trim();
          if (chkTestar) corpo.testar_agora = !!chkTestar.checked;
          const r = await mudar('POST', BASE, corpo);
          const s = obj(obj(r.dados).sonda);
          avisar(
            s && s.ok
              ? `Proxy salvo e conectado (${txt(s.ip_saida, 'sem IP')}).`
              : 'Proxy salvo.',
          );
        } else {
          await mudar('PATCH', `${BASE}/${enc(existente.id)}`, corpo);
          avisar('Proxy atualizado.');
        }
        await carregar();
        return true;
      },
    });
  }

  function abrirModalUsarComoNo(p) {
    const slug = txt(p.slug);
    const nome = txt(p.nome, slug);
    const loc = [txt(p.pais), txt(p.regiao)].filter(Boolean).join(' · ');
    const host = txt(p.host);
    const pareavel = !host.endsWith('.fly.dev') && !slug.includes('fly') && !slug.includes('farm-node');
    const dlg = abrirDialogo({
      titulo: `Usar ${nome} como nó`,
      corpo: [
        h('p', pareavel
          ? 'Se esta máquina tiver pelo menos 1 GB de RAM e acesso SSH/WireGuard, dá para pareá-la como nó leve do CorpPane (rodando tarefas shell e chamadas MCP), mantendo este túnel como saída proxy.'
          : 'Micro-VMs de ~256 MB RAM (como instâncias Fly.io mínimas) não comportam processos Node/CLIs do motor sem OOM; mantenha como saída proxy HTTP/SOCKS5 e pareie apenas VPS com ≥ 1 GB de RAM.'),
        h('dl.n4t-meta',
          h('div', h('dt', 'Proxy'), h('dd.mono', seguro(`@${slug}`))),
          host ? h('div', h('dt', 'Host / Porta'), h('dd.mono', seguro(`${host}:${txt(p.porta)}`))) : null,
          loc ? h('div', h('dt', 'Região'), h('dd', seguro(loc))) : null),
      ].filter(Boolean),
      rodape: [
        botao('Fechar', {}, () => dlg.close()),
        botao('Ir para Máquinas e parear', { classe: 'primario', 'data-acao': 'ir-parear-no' }, () => {
          dlg.close();
          emitir('navegar', { vista: 'conexoes', subvista: 'parear' });
        }),
      ],
    });
  }

  function cartaoProxy(p, admin) {
    const id = txt(p.id);
    const slug = txt(p.slug);
    const emTeste = testando.has(id);
    const ligado = p.habilitado !== false;
    const loc = [txt(p.pais), txt(p.regiao)].filter(Boolean).join(' · ') || '—';
    const end = p.host ? `${txt(p.host)}:${txt(p.porta)}` : 'Visível apenas ao administrador';
    return h('article.cartao.orq-card.px-card', { 'data-proxy': id, 'data-proxy-slug': slug },
      h('div.px-card-cab',
        h('div.px-card-tit',
          h('strong', seguro(p.nome)),
          h('span.px-slug', seguro(`@${slug}`))),
        h('div.px-selos',
          seloEstado(txt(p.estado, 'nao_conferido')),
          h('span.selo.px-proto', seguro(txt(p.protocolo, 'socks5h'))),
          p.padrao ? seloTexto('padrão', 'marca') : null,
          p.tem_auth ? seloTexto('auth') : null)),
      h('div.px-end', seguro(end)),
      h('dl.n4t-meta',
        h('div', h('dt', 'IP de saída'), h('dd.mono', seguro(txt(p.ultimo_ip_saida, '—')))),
        h('div', h('dt', 'Latência'), h('dd.num', p.ultima_latencia_ms !== null && p.ultima_latencia_ms !== undefined ? `${num(p.ultima_latencia_ms)} ms` : '—')),
        h('div', h('dt', 'Região'), h('dd', seguro(loc))),
        h('div', h('dt', 'Agentes'), h('dd', ligado && p.permitir_agentes !== false ? 'Liberado (orq_proxies)' : 'Bloqueado')),
        h('div', h('dt', 'Sonda / Usos'), h('dd', `${quando(p.ultima_sonda_em)} · ${num(p.total_usos || 0)} uso(s)`))),
      p.ultimo_erro ? h('p.px-erro', { role: 'note' }, 'Último erro: ', seguro(p.ultimo_erro)) : null,
      p.notas ? h('p.apoio.n4t-quebra', seguro(p.notas)) : null,
      admin
        ? h('div.acoes',
          botao(emTeste ? 'Testando…' : 'Testar', {
            classe: 'pequeno', disabled: emTeste ? true : undefined, 'data-acao': 'testar-proxy',
          }, () => testarUm(p)),
          !p.padrao && ligado
            ? botao('Definir padrão', { classe: 'pequeno', 'data-acao': 'padrao-proxy' },
              () => patchProxy(p, { padrao: true }, `${slug} definido como padrão.`))
            : null,
          botao('Editar', { classe: 'pequeno', icone: 'editar', 'data-acao': 'editar-proxy' },
            () => abrirModalProxy(p)),
          botao(ligado ? 'Desligar' : 'Ligar', {
            classe: 'pequeno', 'data-acao': 'alternar-proxy',
          }, () => patchProxy(p, { habilitado: !ligado }, ligado ? 'Proxy desligado.' : 'Proxy ligado.')),
          botao('Usar como nó', {
            classe: 'pequeno', 'data-acao': 'usar-como-no',
          }, () => abrirModalUsarComoNo(p)),
          botao('Remover', {
            classe: 'perigo pequeno', 'data-acao': 'remover-proxy',
          }, () => removerProxy(p)))
        : null);
  }

  function blocoNativas(d) {
    const warp = obj(d.warp);
    const nos = lista(d.nos_proxy);
    const temWarp = warp && (warp.habilitado || (warp.estado && warp.estado !== 'nao_configurado'));
    if (!temWarp && !nos.length) return null;
    const itens = [];
    if (temWarp) {
      itens.push(h('div.px-nativa-linha', { 'data-saida-nativa': 'warp' },
        h('span', h('strong', 'Cloudflare WARP local'), ' ',
          warp.bind ? h('span.px-slug', seguro(warp.bind)) : null,
          warp.ip_saida ? h('span.apoio', ' · saída ', seguro(warp.ip_saida)) : null),
        seloEstado(txt(warp.estado, warp.habilitado ? 'ligado' : 'desligado'))));
    }
    for (const n of nos) {
      itens.push(h('div.px-nativa-linha', { 'data-saida-nativa': txt(n.no_id) },
        h('span', h('strong', seguro(txt(n.nome, txt(n.no_id)))),
          h('span.apoio', ' · proxy no PC habilitado')),
        seloEstado(n.online ? 'conectado' : 'desconectado')));
    }
    return h('section.px-subsec', { 'aria-label': 'Saídas nativas' },
      h('h3.n4t-sub', 'Saídas nativas do servidor / PC'),
      ...itens);
  }

  function blocoTuneis(d, admin) {
    const tuneis = lista(d.tuneis_ativos);
    if (!tuneis.length) return null;
    return h('section.px-subsec', { 'aria-label': 'Túneis ativos dos agentes' },
      h('h3.n4t-sub', `Túneis locais ativos (${tuneis.length})`),
      h('div.n4t-grade', tuneis.map((t) => h('article.cartao.orq-card.px-card', { 'data-tunel-proxy': txt(t.tunel_id) },
        h('div.px-card-cab',
          h('strong.mono', seguro(txt(t.proxy_url))),
          seloTexto(txt(t.proxy_slug), 'ok')),
        h('div.apoio',
          t.conversa_id ? `Conversa #${t.conversa_id} · ` : '',
          `Expira em ${quando(t.expira_em)}`),
        h('div.acoes',
          botao('Copiar URL', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(t.proxy_url, avisar)),
          admin ? botao('Fechar túnel', { classe: 'perigo pequeno', 'data-acao': 'fechar-tunel-proxy' }, () => fecharTunel(t)) : null)))));
  }

  function blocoUsos(d) {
    const usos = lista(d.usos_recentes);
    if (!usos.length) return null;
    return h('section.px-subsec', { 'aria-label': 'Últimos usos e sondas' },
      h('h3.n4t-sub', 'Últimos usos e sondas'),
      tabela('Histórico recente de proxies', ['Horário', 'Proxy', 'Ação', 'Destino / Ator', 'Latência', 'Estado'],
        usos.slice(0, 25).map((u) => h('tr',
          h('td', quando(u.em)),
          h('td.mono', seguro(u.proxy_slug)),
          h('td', seguro(u.acao)),
          h('td', seguro(txt(u.destino_host, txt(u.ator)))),
          h('td.num', u.latencia_ms !== null && u.latencia_ms !== undefined ? `${num(u.latencia_ms)} ms` : '—'),
          h('td', u.ok ? seloEstado('ok') : seloEstado('erro'))))));
  }

  function desenhar() {
    if (destruido) return;
    if (situacao === 'inicial' || situacao === 'carregando') {
      const esq = esqueleto(3);
      esq.setAttribute('data-estado', 'carregando');
      limpar(wrap, esq);
      return;
    }
    if (situacao === 'erro') {
      limpar(wrap,
        h('p.alerta', { role: 'alert', 'data-estado': 'erro' }, textoErro(erroAtual)),
        botao('Tentar de novo', { classe: 'pequeno' }, () => carregar()));
      return;
    }

    const d = obj(dados);
    const admin = souAdminPessoa();
    const proxies = lista(d.proxies);
    const resumo = obj(d.resumo);
    const comAtencao = Number(resumo.degradados || 0) + Number(resumo.indisponiveis || 0);

    const acoesTopo = admin
      ? [
        proxies.length
          ? botao(testandoTodos ? 'Testando…' : 'Testar todos', {
            classe: 'pequeno', disabled: testandoTodos ? true : undefined, 'data-acao': 'testar-todos-proxies',
          }, () => testarTodos())
          : null,
        botao('Adicionar proxy', {
          classe: 'primario', icone: 'novo', 'data-acao': 'adicionar-proxy',
        }, () => abrirModalProxy(null)),
      ]
      : [];

    const cab = cabSecao(
      'Proxies conectados',
      'Saídas SOCKS5/HTTP com IP verificado, latência ao vivo e uso pelos agentes via orq_proxies.',
      ...acoesTopo,
    );
    const kpis = resumoTopo([
      [Number(resumo.conectados || 0), 'Conectadas', 'ok'],
      [comAtencao, 'Com falha', comAtencao > 0 ? 'vez' : ''],
      [Number(resumo.liberados_agentes || 0), 'Para agentes', 'marca'],
      [Number(resumo.total_usos || 0), 'Usos totais', ''],
    ]);

    const grade = proxies.length
      ? h('div.n4t-grade', proxies.map((p) => cartaoProxy(p, admin)))
      : vazioN4('Nenhum proxy conectado',
        'Adicione o proxy de uma VPS (SOCKS5/HTTP) ou provedor para que agentes saiam por IPs dedicados sem expor senhas.');

    limpar(wrap,
      cab,
      kpis,
      grade,
      blocoNativas(d),
      blocoTuneis(d, admin),
      blocoUsos(d));
  }

  carregar();

  return {
    recarregar: () => carregar(),
    destruir() {
      destruido = true;
      if (ctl) ctl.abort();
      ctl = null;
      testando.clear();
      limpar(raiz);
    },
  };
}
