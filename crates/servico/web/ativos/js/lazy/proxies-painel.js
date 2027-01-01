// Sub-vista lazy Conexões > Proxies (migração 112 + /api/v1/conexoes/proxies).
// Regras invioláveis: 0 B na Faixa 1, DOM exclusivo via createElement/textContent, texto externo via seguro().

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin, emitir } from '../estado.js';
import { chamar } from '../api.js';
import { avisar, abrirDialogo } from '../dialogos.js';
import { esqueleto } from '../vistas.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, lista, obj, enc, ler, mudar, textoErro, vazioN4,
  cabSecao, resumoTopo, seloEstado, tabela, seletor, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto,
} from './n4t-comum.js';

const BASE = '/api/v1/conexoes/proxies';
const BASE_PROVEDORES = '/api/v1/conexoes/proxies/provedores';
const PROTOCOLOS = [['socks5h', 'SOCKS5H (DNS remoto)'], ['socks5', 'SOCKS5'], ['http', 'HTTP'], ['https', 'HTTPS']];
const PROTOCOLOS_PROVEDOR = [['socks5h', 'SOCKS5H (DNS remoto)'], ['socks5', 'SOCKS5'], ['http', 'HTTP']];
const TIPOS_PROXY_SELLER = [['isp', 'ISP'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6'], ['mobile', 'Mobile'], ['mix', 'Mix']];
const ORIGENS = [['manual', 'Manual'], ['vps', 'VPS'], ['provedor', 'Provedor'], ['warp', 'WARP'], ['no_pc', 'Nó PC']];
const FORMATOS_EXPORT = [
  ['host_porta_auth', 'host:porta:usuario:senha (.txt — Anti-detect / bots)'],
  ['url', 'protocolo://<usuario>:<senha>@host:porta (.txt — URLs)'],
  ['auth_host_porta', 'usuario:senha@host:porta (.txt)'],
  ['csv', 'Planilha CSV (.csv — Excel / Google Sheets)'],
  ['json', 'JSON estruturado (.json)'],
  ['env', 'Variáveis .env (.env)'],
];
const PROTOCOLOS_EXPORT = [
  ['padrao', 'Padrão de cada proxy'],
  ['http', 'Forçar HTTP (usa porta HTTP do provedor quando houver)'],
  ['socks5', 'Forçar SOCKS5 (usa porta SOCKS5 do provedor quando houver)'],
];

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

function urlHttpsSegura(u) {
  const s = txt(u).trim();
  return /^https:\/\/[^\s"'<>]+$/i.test(s) ? s : '';
}

function infoIndicacaoProvedor(d, provedor = 'proxy_seller') {
  const itens = lista(obj(d).provedores_suportados);
  const item = itens.find((x) => txt(x && x.provedor).toLowerCase() === provedor);
  if (!item) return null;
  const url = urlHttpsSegura(item.indicacao_url);
  const cupom = txt(item.indicacao_cupom).trim();
  if (!url && !cupom) return null;
  return { rotulo: txt(item.rotulo, 'Proxy-Seller'), url, cupom };
}

function seloTexto(texto, classeExtra = '') {
  return h(`span.selo${classeExtra ? '.' + classeExtra : ''}`, texto);
}

function formatarHostPorta(host, porta) {
  const hLimpo = txt(host).trim();
  const pStr = txt(porta).trim();
  if (!hLimpo || !pStr) return '';
  return hLimpo.includes(':') && !hLimpo.startsWith('[') ? `[${hLimpo}]:${pStr}` : `${hLimpo}:${pStr}`;
}

function montarUrlSemSenha(protocolo, host, porta, usuario) {
  const hp = formatarHostPorta(host, porta);
  if (!hp) return '';
  const proto = txt(protocolo, 'socks5h').trim();
  const usr = txt(usuario).trim();
  return usr ? `${proto}://${enc(usr)}@${hp}` : `${proto}://${hp}`;
}

function codificarUserinfoJs(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function mascararSenhaNoTexto(texto, senha) {
  const s = txt(senha);
  if (!s) return txt(texto);
  let out = txt(texto);
  const encRfc = codificarUserinfoJs(s);
  const encStd = encodeURIComponent(s);
  if (encRfc && encRfc !== s) out = out.split(encRfc).join('••••••');
  if (encStd && encStd !== s && encStd !== encRfc) out = out.split(encStd).join('••••••');
  return out.split(s).join('••••••');
}

function dispararDownloadTexto(conteudo, nomeArquivo, mime = 'text/plain; charset=utf-8') {
  if (typeof Blob !== 'function' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function' || typeof document === 'undefined') {
    return false;
  }
  const blob = new Blob([String(conteudo ?? '')], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: nomeArquivo || 'proxies-corppane.txt', rel: 'noopener noreferrer', hidden: true });
  document.body.append(a);
  if (typeof a.click === 'function') a.click();
  a.remove();
  const t = setTimeout(() => {
    try { URL.revokeObjectURL(url); } catch { /* ignora */ }
  }, 1000);
  if (t && typeof t.unref === 'function') t.unref();
  return true;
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
  let filtroTexto = '';
  let filtroEstado = 'todos';
  const testando = new Set();
  const sincronizando = new Set();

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

  async function sincronizarProvedor(prov) {
    const id = txt(prov.id);
    if (!id || sincronizando.has(id)) return;
    sincronizando.add(id);
    desenhar();
    try {
      const r = await mudar('POST', `${BASE_PROVEDORES}/${enc(id)}/sincronizar`, { testar_apos: true });
      const s = obj(obj(r.dados).sync);
      const partes = [
        `${num(s.total_remoto)} remoto(s)`,
        `${num(s.criados)} novo(s)`,
        `${num(s.atualizados)} atualizado(s)`,
      ];
      if (Number(s.desligados || 0) > 0) partes.push(`${num(s.desligados)} desligado(s)`);
      if (Number(s.sondados_ok || 0) + Number(s.sondados_erro || 0) > 0) {
        partes.push(`${num(s.sondados_ok)} conectado(s)`);
      }
      avisar(`${txt(prov.nome)}: ${partes.join(' · ')}.`, Number(s.sondados_erro || 0) > 0);
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
      await carregar();
    } finally {
      sincronizando.delete(id);
      desenhar();
    }
  }

  async function removerProvedor(prov) {
    const ok = await confirmarDestrutivo({
      titulo: `Remover conexão ${txt(prov.nome, 'Proxy-Seller')}?`,
      texto: 'Remove a sincronização deste provedor. Os proxies já cadastrados e a chave no Cofre são mantidos.',
      rotuloOk: 'Remover provedor',
    });
    if (!ok) return;
    try {
      await mudar('DELETE', `${BASE_PROVEDORES}/${enc(prov.id)}`, {});
      avisar('Provedor removido.');
      await carregar();
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  async function abrirModalProvedor(existente = null) {
    const editando = !!existente;
    let chavesCofre = [];
    let infoInd = infoIndicacaoProvedor(dados);
    try {
      const r = await ler(BASE_PROVEDORES);
      const dProv = obj(r.dados);
      chavesCofre = lista(dProv.chaves_cofre);
      infoInd = infoIndicacaoProvedor(dProv) || infoInd;
    } catch {
      chavesCofre = [];
    }

    const nomeInp = h('input.campo', {
      type: 'text', maxlength: '80', autocomplete: 'off',
      value: txt(existente && existente.nome, 'Proxy-Seller Brasil'),
      placeholder: 'Ex.: Proxy-Seller Brasil',
      'aria-label': 'Nome da conexão do provedor', 'data-campo': 'prov-nome',
    });
    const opcoesCofre = [
      ['__nova__', editando ? 'Manter chave atual ou salvar nova abaixo' : 'Salvar nova chave de API no Cofre'],
      ...chavesCofre.map((c) => [
        txt(c.id),
        `${txt(c.nome)} (${txt(c.escopo)}${c.sufixo_mascarado ? ` · ${txt(c.sufixo_mascarado)}` : ''})`,
      ]),
    ];
    const valorCofreInicial = editando && existente.chave_cofre_id && chavesCofre.some((c) => txt(c.id) === txt(existente.chave_cofre_id))
      ? txt(existente.chave_cofre_id)
      : '__nova__';
    const cofreSel = seletor('Chave de API no Cofre', opcoesCofre, valorCofreInicial, {
      'data-campo': 'prov-chave-cofre',
    });
    const apiKeyCampo = campoSegredo(
      editando ? 'Nova chave de API (opcional, substitui no Cofre)' : 'Chave de API da Proxy-Seller (salva cifrada no Cofre)',
      'prov-api-key',
    );
    const atualizarVisibilidadeApiKey = () => {
      const usarNova = cofreSel.value === '__nova__';
      apiKeyCampo.el.hidden = !usarNova;
    };
    cofreSel.addEventListener('change', atualizarVisibilidadeApiKey);
    atualizarVisibilidadeApiKey();

    const protoSel = seletor('Protocolo dos proxies', PROTOCOLOS_PROVEDOR, txt(existente && existente.protocolo_padrao, 'socks5h'), {
      'data-campo': 'prov-protocolo',
    });

    const tiposAtuais = new Set(
      editando && Array.isArray(existente.tipos) && existente.tipos.length
        ? existente.tipos.map((t) => txt(t).toLowerCase())
        : ['isp', 'ipv4'],
    );
    const checksTipos = TIPOS_PROXY_SELLER.map(([cod, rot]) => {
      const inp = h('input', {
        type: 'checkbox',
        checked: tiposAtuais.has(cod) ? true : undefined,
        'data-campo': `prov-tipo-${cod}`,
      });
      return { cod, el: h('label.n4t-check.px-tipo-check', inp, h('span', rot)), inp };
    });

    const chkAgentes = h('input', {
      type: 'checkbox',
      checked: !existente || existente.permitir_agentes_padrao !== false ? true : undefined,
      'data-campo': 'prov-agentes',
    });
    const chkDesligar = h('input', {
      type: 'checkbox',
      checked: !existente || existente.desligar_ausentes !== false ? true : undefined,
      'data-campo': 'prov-desligar-ausentes',
    });
    const chkSyncAgora = !editando
      ? h('input', { type: 'checkbox', checked: true, 'data-campo': 'prov-sync-agora' })
      : null;

    dialogoForm({
      titulo: editando ? `Editar ${txt(existente.nome)}` : 'Conectar Proxy-Seller',
      rotuloOk: editando ? 'Salvar provedor' : 'Conectar e sincronizar',
      rotuloEnviando: editando ? 'Salvando…' : 'Conectando…',
      corpo: [
        h('p.apoio', 'A chave de API é gravada cifrada no Cofre do CorpPane e nunca volta pela API nem para agentes. Cada proxy importado mantém credenciais isoladas (inclusive slots ISP no mesmo gateway).'),
        !editando ? blocoIndicacaoProxySeller(infoInd, { compacto: true }) : null,
        h('div.px-modal-linha-dupla',
          h('label.rotulo', 'Nome', nomeInp),
          h('label.rotulo', 'Protocolo padrão', protoSel)),
        h('label.rotulo', 'Chave de API no Cofre', cofreSel),
        apiKeyCampo.el,
        h('fieldset.px-tipos-grupo',
          h('legend.rotulo', 'Tipos de proxy a sincronizar'),
          h('div.px-tipos-lista', ...checksTipos.map((x) => x.el))),
        h('label.n4t-check', chkAgentes, h('span', 'Liberar proxies sincronizados para agentes (orq_proxies)')),
        h('label.n4t-check', chkDesligar, h('span', 'Desligar automaticamente proxies expirados ou removidos do provedor')),
        chkSyncAgora ? h('label.n4t-check', chkSyncAgora, h('span', 'Sincronizar e testar proxies agora ao salvar')) : null,
      ],
      enviar: async () => {
        const nome = nomeInp.value.trim();
        const tipos = checksTipos.filter((x) => x.inp.checked).map((x) => x.cod);
        const apiKey = apiKeyCampo.lerEZerar().trim();
        const cofreEscolhido = cofreSel.value;
        if (!nome) throw 'Informe o nome da conexão.';
        if (!tipos.length) throw 'Selecione ao menos um tipo de proxy (ex.: ISP ou IPv4).';

        const corpo = {
          nome,
          protocolo_padrao: protoSel.value,
          tipos,
          permitir_agentes_padrao: !!chkAgentes.checked,
          desligar_ausentes: !!chkDesligar.checked,
        };
        if (cofreEscolhido && cofreEscolhido !== '__nova__') {
          corpo.chave_cofre_id = cofreEscolhido;
        } else if (apiKey) {
          corpo.api_key = apiKey;
        } else if (!editando) {
          throw 'Informe a chave de API da Proxy-Seller ou escolha uma chave já salva no Cofre.';
        }

        if (!editando) {
          corpo.provedor = 'proxy_seller';
          corpo.sincronizar_agora = chkSyncAgora ? !!chkSyncAgora.checked : true;
          corpo.testar_apos = true;
          const r = await mudar('POST', BASE_PROVEDORES, corpo);
          const dResp = obj(r.dados);
          const s = obj(dResp.sync);
          if (dResp.sync_erro) {
            avisar(`Provedor salvo no Cofre, mas a sincronização falhou: ${txt(dResp.sync_erro)}`, true);
          } else if (s && Object.keys(s).length) {
            avisar(`Proxy-Seller conectado: ${num(s.criados)} novo(s), ${num(s.atualizados)} atualizado(s), ${num(s.sondados_ok)} conectado(s).`);
          } else {
            avisar('Provedor Proxy-Seller conectado.');
          }
        } else {
          await mudar('PATCH', `${BASE_PROVEDORES}/${enc(existente.id)}`, corpo);
          avisar('Provedor atualizado.');
        }
        await carregar();
        return true;
      },
    });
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

  function abrirModalConexao(p) {
    const id = txt(p.id);
    const slug = txt(p.slug);
    const nome = txt(p.nome, slug);
    const host = txt(p.host);
    const porta = p.porta !== null && p.porta !== undefined ? String(p.porta) : '';
    const proto = txt(p.protocolo, 'socks5h');
    const usuario = txt(p.usuario);
    const ipSaida = txt(p.ultimo_ip_saida);
    const pmeta = p.provedor_meta ? obj(p.provedor_meta) : null;
    const portaHttp = pmeta && pmeta.porta_http ? String(pmeta.porta_http) : (proto === 'http' || proto === 'https' ? porta : '');
    const portaSocks = pmeta && pmeta.porta_socks ? String(pmeta.porta_socks) : (proto === 'socks5h' || proto === 'socks5' ? porta : '');
    const hp = formatarHostPorta(host, porta);
    const urlSemSenha = montarUrlSemSenha(proto, host, porta, usuario);

    let cred = null;
    let carregandoCred = false;
    let mostrarSenha = false;
    let erroCred = '';

    const linhaCopiavel = (rotulo, valorCopiar, { exibicao = null, acao = undefined, extras = [] } = {}) => {
      const mostrado = exibicao !== null ? exibicao : valorCopiar;
      return h('div.px-copy-row',
        h('div.px-copy-info',
          h('span.px-copy-rot', rotulo),
          h('code.px-copy-val', seguro(mostrado))),
        h('div.px-copy-acoes',
          ...extras,
          botao('Copiar', {
            classe: 'pequeno',
            icone: 'copiar',
            'aria-label': `Copiar ${rotulo}`,
            'data-acao': acao,
          }, () => copiarTexto(valorCopiar, (m, err) => avisar(err ? m : `${rotulo} copiado.`, err)))));
    };

    const areaCred = h('div.px-cred-area');

    async function buscarCredenciais() {
      if (cred) return cred;
      if (carregandoCred) return null;
      carregandoCred = true;
      erroCred = '';
      desenharCred();
      try {
        const r = await chamar(`${BASE}/${enc(id)}/credenciais`, { metodo: 'POST' });
        cred = obj(obj(r.dados).proxy);
        return cred;
      } catch (e) {
        erroCred = textoErro(e);
        avisar(erroCred, true);
        return null;
      } finally {
        carregandoCred = false;
        desenharCred();
      }
    }

    function desenharCred() {
      if (!cred) {
        if (!p.tem_senha) {
          const hpAuth = usuario ? `${hp}:${usuario}` : hp;
          const curlCmd = urlSemSenha ? `curl -x '${urlSemSenha.replace(/'/g, "'\\''")}' https://api.ipify.org` : '';
          limpar(areaCred,
            h('h4.px-subtit', 'Formatos prontos'),
            hpAuth ? linhaCopiavel('host:porta', hpAuth, { acao: 'copiar-hpus-sem-senha' }) : null,
            urlSemSenha ? linhaCopiavel('URL completa', urlSemSenha, { acao: 'copiar-url-sem-senha' }) : null,
            curlCmd ? linhaCopiavel('Comando curl', curlCmd, { acao: 'copiar-curl-sem-senha' }) : null);
          return;
        }
        limpar(areaCred,
          h('div.px-cred-box',
            h('p.apoio', 'A senha fica cifrada no Cofre e só é aberta sob demanda (o acesso fica registrado na auditoria).'),
            erroCred ? h('p.px-erro', { role: 'alert' }, erroCred) : null,
            h('div.acoes',
              botao(carregandoCred ? 'Abrindo…' : 'Copiar URL com senha', {
                classe: 'primario pequeno',
                icone: 'copiar',
                disabled: carregandoCred ? true : undefined,
                'data-acao': 'copiar-url-com-senha',
              }, async () => {
                const c = await buscarCredenciais();
                const u = txt(obj(c && c.formatos).url);
                if (u) copiarTexto(u, (m, err) => avisar(err ? m : 'URL com senha copiada.', err));
              }),
              botao(carregandoCred ? 'Abrindo…' : 'Copiar host:porta:user:pass', {
                classe: 'pequeno',
                icone: 'copiar',
                disabled: carregandoCred ? true : undefined,
                'data-acao': 'copiar-hpus-proxy',
              }, async () => {
                const c = await buscarCredenciais();
                const v = txt(obj(c && c.formatos).host_porta_auth);
                if (v) copiarTexto(v, (m, err) => avisar(err ? m : 'host:porta:usuario:senha copiado.', err));
              }),
              botao(carregandoCred ? 'Abrindo…' : 'Revelar credenciais', {
                classe: 'pequeno',
                disabled: carregandoCred ? true : undefined,
                'data-acao': 'revelar-credenciais-proxy',
              }, () => buscarCredenciais()))));
        return;
      }

      const fmt = obj(cred.formatos);
      const senhaReal = txt(cred.senha);
      const preview = (v) => (mostrarSenha ? txt(v) : mascararSenhaNoTexto(v, senhaReal));
      const btMostrar = senhaReal
        ? botao(mostrarSenha ? 'Ocultar' : 'Mostrar', {
          classe: 'pequeno fantasma',
          'data-acao': 'alternar-mostrar-senha-proxy',
        }, () => {
          mostrarSenha = !mostrarSenha;
          desenharCred();
        })
        : null;

      limpar(areaCred,
        h('div.px-cred-cab',
          h('h4.px-subtit', 'Credenciais e formatos prontos'),
          btMostrar),
        senhaReal
          ? linhaCopiavel('Senha', senhaReal, {
            exibicao: mostrarSenha ? senhaReal : '••••••••••••',
            acao: 'copiar-senha-proxy',
          })
          : null,
        fmt.url
          ? linhaCopiavel(`URL ${proto.toUpperCase()}`, fmt.url, {
            exibicao: preview(fmt.url),
            acao: 'copiar-url-revelada',
          })
          : null,
        fmt.url_http && fmt.url_http !== fmt.url
          ? linhaCopiavel('URL HTTP', fmt.url_http, {
            exibicao: preview(fmt.url_http),
            acao: 'copiar-url-http-revelada',
          })
          : null,
        fmt.url_socks5 && fmt.url_socks5 !== fmt.url
          ? linhaCopiavel('URL SOCKS5', fmt.url_socks5, {
            exibicao: preview(fmt.url_socks5),
            acao: 'copiar-url-socks5-revelada',
          })
          : null,
        fmt.host_porta_auth
          ? linhaCopiavel('host:porta:usuario:senha', fmt.host_porta_auth, {
            exibicao: preview(fmt.host_porta_auth),
            acao: 'copiar-hpus-revelado',
          })
          : null,
        fmt.auth_host_porta
          ? linhaCopiavel('usuario:senha@host:porta', fmt.auth_host_porta, {
            exibicao: preview(fmt.auth_host_porta),
            acao: 'copiar-ahp-revelado',
          })
          : null,
        fmt.curl
          ? linhaCopiavel('Comando curl', fmt.curl, {
            exibicao: preview(fmt.curl),
            acao: 'copiar-curl-revelado',
          })
          : null);
    }

    desenharCred();

    const corpoBasico = [
      h('div.px-copy-lista',
        host ? linhaCopiavel('Host', host, { acao: 'copiar-host-proxy' }) : null,
        porta ? linhaCopiavel('Porta', porta, { acao: 'copiar-porta-proxy' }) : null,
        portaHttp && portaHttp !== porta ? linhaCopiavel('Porta HTTP', portaHttp, { acao: 'copiar-porta-http-proxy' }) : null,
        portaSocks && portaSocks !== porta ? linhaCopiavel('Porta SOCKS5', portaSocks, { acao: 'copiar-porta-socks-proxy' }) : null,
        usuario ? linhaCopiavel('Usuário', usuario, { acao: 'copiar-usuario-proxy' }) : null,
        ipSaida ? linhaCopiavel('IP de saída', ipSaida, { acao: 'copiar-ip-saida-proxy' }) : null,
        hp ? linhaCopiavel('Endereço (host:porta)', hp, { acao: 'copiar-hp-proxy' }) : null,
        urlSemSenha && p.tem_senha ? linhaCopiavel('URL (sem senha)', urlSemSenha, { acao: 'copiar-url-sem-senha-proxy' }) : null),
      areaCred,
    ];

    const dlg = abrirDialogo({
      titulo: `Dados de conexão — ${nome}`,
      classe: 'n4t-dlg.px-dlg-conexao',
      corpo: corpoBasico,
      rodape: [botao('Fechar', { 'data-acao': 'fechar-conexao-proxy' }, () => dlg.close())],
      aoFechar: () => {
        cred = null;
        mostrarSenha = false;
        erroCred = '';
        limpar(areaCred);
      },
    });
  }

  function abrirModalExportar(todos, filtrados) {
    const nConectados = todos.filter((p) => p.habilitado !== false && p.estado === 'conectado').length;
    const nHabilitados = todos.filter((p) => p.habilitado !== false).length;
    const filtroAtivo = Boolean(filtroTexto.trim() || filtroEstado !== 'todos') && filtrados.length !== todos.length;

    const opcoesEscopo = [
      ...(filtroAtivo ? [['filtrados', `Somente filtrados na tela (${filtrados.length})`]] : []),
      ['todos', `Todos os proxies (${todos.length})`],
      ['conectados', `Somente conectados (${nConectados})`],
      ['habilitados', `Somente habilitados (${nHabilitados})`],
    ];
    const escopoSel = seletor('Escopo da exportação', opcoesEscopo, filtroAtivo ? 'filtrados' : 'todos', {
      'data-campo': 'export-escopo',
    });
    const formatoSel = seletor('Formato do arquivo', FORMATOS_EXPORT, 'host_porta_auth', {
      'data-campo': 'export-formato',
    });
    const protoSel = seletor('Protocolo / porta', PROTOCOLOS_EXPORT, 'padrao', {
      'data-campo': 'export-protocolo',
    });
    const chkSenhas = h('input', {
      type: 'checkbox',
      'data-campo': 'export-incluir-senhas',
    });
    const avisoSenhas = h('p.alerta', { role: 'note', hidden: true, 'data-aviso-export-senhas': '1' },
      'Atenção: o texto copiado ou arquivo baixado conterá senhas em texto plano. Esta exportação fica registrada na auditoria.');
    const resumoQtd = h('p.apoio', { 'data-resumo-export': '1' });
    const erroBox = h('div.alerta', { role: 'alert', hidden: true });

    let exportando = false;
    const btCopiar = botao('Copiar lista', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'exportar-copiar' });
    const btBaixar = botao('Baixar arquivo', { classe: 'primario', icone: 'baixar', 'data-acao': 'exportar-baixar' });

    const contarEscopo = () => {
      const esc = escopoSel.value;
      if (esc === 'filtrados') return filtrados.length;
      if (esc === 'conectados') return nConectados;
      if (esc === 'habilitados') return nHabilitados;
      return todos.length;
    };

    const atualizarEstado = () => {
      const n = contarEscopo();
      avisoSenhas.hidden = !chkSenhas.checked;
      resumoQtd.textContent = `${n} proxy(s) selecionado(s) para exportação.`;
      const semItens = n === 0 || exportando;
      btCopiar.disabled = semItens;
      btBaixar.disabled = semItens;
    };

    escopoSel.addEventListener('change', atualizarEstado);
    formatoSel.addEventListener('change', atualizarEstado);
    protoSel.addEventListener('change', atualizarEstado);
    chkSenhas.addEventListener('change', atualizarEstado);
    atualizarEstado();

    const montarCorpoExport = () => {
      const esc = escopoSel.value;
      const corpo = {
        formato: formatoSel.value,
        protocolo: protoSel.value,
        incluir_senhas: !!chkSenhas.checked,
      };
      if (esc === 'filtrados') corpo.ids = filtrados.map((p) => txt(p.id)).filter(Boolean);
      else if (esc === 'conectados') corpo.apenas_conectados = true;
      else if (esc === 'habilitados') corpo.apenas_habilitados = true;
      return corpo;
    };

    const executarExport = async (modo) => {
      if (exportando) return;
      exportando = true;
      erroBox.hidden = true;
      atualizarEstado();
      try {
        const r = await chamar(`${BASE}/exportar`, { metodo: 'POST', corpo: montarCorpoExport() });
        const dExp = obj(r.dados);
        const conteudo = txt(dExp.conteudo);
        const total = Number(dExp.total || 0);
        if (total === 0) {
          erroBox.hidden = false;
          erroBox.textContent = 'Nenhum proxy encontrado para o filtro selecionado.';
          return;
        }
        if (modo === 'copiar') {
          let falhou = false;
          await copiarTexto(conteudo, (m, err) => {
            falhou = !!err;
            avisar(err ? m : `${total} proxy(s) copiado(s) (${txt(dExp.formato)}).`, err);
          });
          if (!falhou) dlg.close();
        } else {
          const nomeArq = txt(dExp.nome_arquivo, 'proxies-corppane.txt');
          const mime = txt(dExp.mime, 'text/plain; charset=utf-8');
          const ok = dispararDownloadTexto(conteudo, nomeArq, mime);
          avisar(ok ? `Arquivo ${nomeArq} baixado (${total} proxy(s)).` : 'Não deu para iniciar o download neste navegador.', !ok);
          if (ok) dlg.close();
        }
      } catch (e) {
        erroBox.hidden = false;
        erroBox.textContent = textoErro(e);
      } finally {
        exportando = false;
        atualizarEstado();
      }
    };

    btCopiar.addEventListener('click', () => executarExport('copiar'));
    btBaixar.addEventListener('click', () => executarExport('baixar'));

    const dlg = abrirDialogo({
      titulo: 'Exportar proxies',
      classe: 'n4t-dlg.px-dlg-exportar',
      corpo: [
        h('div.form-grade',
          h('label.rotulo', 'Quais proxies incluir', escopoSel),
          h('label.rotulo', 'Formato', formatoSel),
          h('label.rotulo', 'Protocolo e porta', protoSel),
          h('label.n4t-check', chkSenhas, h('span', 'Incluir senhas reais na exportação')),
          avisoSenhas,
          resumoQtd,
          erroBox),
      ],
      rodape: [
        botao('Cancelar', { 'data-acao': 'exportar-cancelar' }, () => dlg.close()),
        btCopiar,
        btBaixar,
      ],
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

  function blocoIndicacaoProxySeller(info, { compacto = false, mostrarConectar = false } = {}) {
    if (!info || (!info.url && !info.cupom)) return null;
    const rotulo = txt(info.rotulo, 'Proxy-Seller');
    return h(`div.px-indicacao${compacto ? '.compacto' : ''}`, { 'data-indicacao-proxy-seller': '1' },
      h('div.px-indicacao-txt',
        h('strong', compacto ? `Contratar proxies na ${rotulo}` : `Ainda não tem conta na ${rotulo}?`),
        h('span.apoio',
          info.cupom ? 'Crie ou renove pelo link de indicação e use o cupom no checkout: ' : 'Crie ou renove proxies diretamente pelo link de indicação.',
          info.cupom ? h('code.px-cupom-cod', { 'data-cupom-proxy-seller': '1' }, seguro(info.cupom)) : null)),
      h('div.px-indicacao-acoes',
        info.url
          ? h('a.botao.pequeno', {
            href: info.url,
            target: '_blank',
            rel: 'noopener noreferrer',
            referrerpolicy: 'no-referrer',
            'data-acao': 'abrir-indicacao-proxy-seller',
          }, `Abrir ${rotulo}`)
          : null,
        info.cupom
          ? botao('Copiar cupom', {
            classe: 'pequeno',
            icone: 'copiar',
            'data-acao': 'copiar-cupom-proxy-seller',
          }, () => copiarTexto(info.cupom, avisar))
          : null,
        mostrarConectar
          ? botao('Conectar provedor', {
            classe: 'primario pequeno',
            'data-acao': 'conectar-provedor-indicacao',
          }, () => abrirModalProvedor(null))
          : null));
  }

  function blocoProvedores(d, admin) {
    if (!admin) return null;
    const provs = lista(d.provedores);
    const infoInd = infoIndicacaoProvedor(d);
    if (!provs.length) {
      if (!infoInd) return null;
      return h('section.px-subsec', { 'aria-label': 'Provedor Proxy-Seller', 'data-secao-provedores': '1' },
        h('h3.n4t-sub', 'Provedor nativo: Proxy-Seller'),
        blocoIndicacaoProxySeller(infoInd, { compacto: false, mostrarConectar: true }));
    }
    return h('section.px-subsec', { 'aria-label': 'Provedores de proxy conectados', 'data-secao-provedores': '1' },
      h('h3.n4t-sub', `Provedores conectados (${provs.length})`),
      h('div.n4t-grade', provs.map((prov) => {
        const id = txt(prov.id);
        const emSync = sincronizando.has(id);
        const tiposTxt = lista(prov.tipos).map((t) => txt(t).toUpperCase()).join(', ') || 'ISP, IPv4';
        const chaveTxt = [txt(prov.chave_cofre_nome, txt(prov.chave_cofre_id)), txt(prov.chave_cofre_sufixo)]
          .filter(Boolean)
          .join(' · ');
        const estadoSync = prov.ultima_sync_ok === true
          ? 'conectado'
          : prov.ultima_sync_ok === false
            ? 'erro'
            : 'nao_conferido';
        return h('article.cartao.orq-card.px-card', { 'data-provedor-proxy': id },
          h('div.px-card-cab',
            h('div.px-card-tit',
              h('strong', seguro(prov.nome)),
              h('span.px-slug', seguro(txt(prov.provedor_rotulo, 'Proxy-Seller')))),
            h('div.px-selos',
              seloEstado(estadoSync),
              h('span.selo.px-proto', seguro(txt(prov.protocolo_padrao, 'socks5h'))))),
          h('dl.n4t-meta',
            h('div', h('dt', 'Cofre'), h('dd.mono', seguro(chaveTxt || '—'))),
            h('div', h('dt', 'Tipos'), h('dd', seguro(tiposTxt))),
            h('div', h('dt', 'Última sync'), h('dd', prov.ultima_sync_em ? `${quando(prov.ultima_sync_em)} · ${num(prov.ultima_sync_total || 0)} proxy(s)` : 'Nunca sincronizado'))),
          prov.ultimo_erro ? h('p.px-erro', { role: 'note' }, 'Último erro: ', seguro(prov.ultimo_erro)) : null,
          h('div.acoes',
            botao(emSync ? 'Sincronizando…' : 'Sincronizar', {
              classe: 'primario pequeno', disabled: emSync ? true : undefined, 'data-acao': 'sincronizar-provedor',
            }, () => sincronizarProvedor(prov)),
            botao('Editar', { classe: 'pequeno', icone: 'editar', 'data-acao': 'editar-provedor' },
              () => abrirModalProvedor(prov)),
            botao('Remover', { classe: 'perigo pequeno', 'data-acao': 'remover-provedor' },
              () => removerProvedor(prov))));
      })),
      infoInd ? h('details.px-detalhes',
        h('summary', `Contratar mais proxies (${txt(infoInd.rotulo, 'Proxy-Seller')})`),
        blocoIndicacaoProxySeller(infoInd, { compacto: true, mostrarConectar: false })) : null);
  }

  function cartaoProxy(p, admin) {
    const id = txt(p.id);
    const slug = txt(p.slug);
    const emTeste = testando.has(id);
    const ligado = p.habilitado !== false;
    const loc = [txt(p.pais), txt(p.regiao)].filter(Boolean).join(' · ') || '—';
    const end = p.host ? formatarHostPorta(p.host, p.porta) : 'Visível apenas ao administrador';
    const pmeta = p.provedor_meta ? obj(p.provedor_meta) : null;
    const portasExtras = pmeta && pmeta.porta_http && pmeta.porta_socks && pmeta.porta_http !== pmeta.porta_socks
      ? `HTTP :${txt(pmeta.porta_http)} · SOCKS :${txt(pmeta.porta_socks)}`
      : '';
    const resumoLinha = [
      txt(p.ultimo_ip_saida, ''),
      p.ultima_latencia_ms !== null && p.ultima_latencia_ms !== undefined ? `${num(p.ultima_latencia_ms)} ms` : '',
      loc !== '—' ? loc : '',
    ].filter(Boolean).join(' · ');

    const acoesMais = admin ? [
      !p.padrao && ligado
        ? botao('Definir padrão', { classe: 'fantasma pequeno', 'data-acao': 'padrao-proxy' },
          () => patchProxy(p, { padrao: true }, `${slug} definido como padrão.`))
        : null,
      botao('Editar', { classe: 'fantasma pequeno', icone: 'editar', 'data-acao': 'editar-proxy' },
        () => abrirModalProxy(p)),
      botao(ligado ? 'Desligar' : 'Ligar', {
        classe: 'fantasma pequeno', 'data-acao': 'alternar-proxy',
      }, () => patchProxy(p, { habilitado: !ligado }, ligado ? 'Proxy desligado.' : 'Proxy ligado.')),
      botao('Usar como nó', {
        classe: 'fantasma pequeno', 'data-acao': 'usar-como-no',
      }, () => abrirModalUsarComoNo(p)),
      botao('Remover', {
        classe: 'perigo pequeno', 'data-acao': 'remover-proxy',
      }, () => removerProxy(p)),
    ].filter(Boolean) : [];

    return h('article.cartao.orq-card.px-card', { 'data-proxy': id, 'data-proxy-slug': slug },
      h('div.px-card-cab',
        h('div.px-card-tit',
          h('strong', seguro(p.nome)),
          h('span.px-slug', seguro(`@${slug}`))),
        h('div.px-selos',
          seloEstado(txt(p.estado, 'nao_conferido')),
          h('span.selo.px-proto', seguro(txt(p.protocolo, 'socks5h'))),
          p.padrao ? seloTexto('padrão', 'marca') : null,
          pmeta && pmeta.tipo_externo ? seloTexto(txt(pmeta.tipo_externo).toUpperCase()) : null,
          p.tem_auth ? seloTexto('auth') : null)),
      h('div.px-end-linha',
        h('div.px-end-txt',
          h('div.px-end', seguro(end)),
          resumoLinha ? h('span.px-resumo-linha', seguro(resumoLinha)) : null,
          portasExtras ? h('span.px-portas-extra', seguro(portasExtras)) : null),
        admin && p.host
          ? botao('Copiar', {
            classe: 'pequeno fantasma px-bt-copiar-inline',
            icone: 'copiar',
            'aria-label': `Copiar endereço ${end}`,
            'data-acao': 'copiar-endpoint-proxy',
          }, (ev) => {
            const bt = ev && ev.currentTarget;
            copiarTexto(end, (m, err) => {
              avisar(err ? m : `${end} copiado.`, err);
              if (bt && !err) {
                bt.textContent = 'Copiado ✓';
                bt.setAttribute('data-copiado', '1');
                const t = setTimeout(() => { bt.textContent = 'Copiar'; bt.removeAttribute('data-copiado'); }, 1500);
                if (t && typeof t.unref === 'function') t.unref();
              }
            });
          })
          : null),
      p.ultimo_erro ? h('p.px-erro', { role: 'note' }, 'Último erro: ', seguro(p.ultimo_erro)) : null,
      admin
        ? h('div.acoes',
          botao('Conexão', {
            classe: 'primario pequeno', icone: 'copiar', 'data-acao': 'ver-conexao-proxy',
          }, () => abrirModalConexao(p)),
          botao(emTeste ? 'Testando…' : 'Testar', {
            classe: 'pequeno', disabled: emTeste ? true : undefined, 'data-acao': 'testar-proxy',
          }, () => testarUm(p)),
          acoesMais.length
            ? h('details.px-mais-menu',
              h('summary', { 'aria-label': `Mais ações para ${p.nome}` }, '⋯'),
              h('div.px-mais-corpo', ...acoesMais))
            : null)
        : null,
      h('details.px-detalhes',
        h('summary', 'Detalhes'),
        h('dl.n4t-meta',
          h('div', h('dt', 'IP de saída'), h('dd.mono', seguro(txt(p.ultimo_ip_saida, '—')))),
          h('div', h('dt', 'Latência'), h('dd.num', p.ultima_latencia_ms !== null && p.ultima_latencia_ms !== undefined ? `${num(p.ultima_latencia_ms)} ms` : '—')),
          h('div', h('dt', 'Região'), h('dd', seguro(loc))),
          admin && p.usuario ? h('div', h('dt', 'Usuário'), h('dd.mono', seguro(p.usuario))) : null,
          pmeta && pmeta.vence_texto ? h('div', h('dt', 'Validade'), h('dd', seguro(pmeta.vence_texto))) : null,
          h('div', h('dt', 'Agentes'), h('dd', ligado && p.permitir_agentes !== false ? 'Liberado (orq_proxies)' : 'Bloqueado')),
          h('div', h('dt', 'Sonda / Usos'), h('dd', `${quando(p.ultima_sonda_em)} · ${num(p.total_usos || 0)} uso(s)`))),
        p.notas ? h('p.apoio.n4t-quebra', seguro(p.notas)) : null));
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
      h('details.px-detalhes',
        h('summary', `Últimos usos e sondas (${Math.min(usos.length, 25)})`),
        tabela('Histórico recente de proxies', ['Horário', 'Proxy', 'Ação', 'Destino / Ator', 'Latência', 'Estado'],
          usos.slice(0, 25).map((u) => h('tr',
            h('td', quando(u.em)),
            h('td.mono', seguro(u.proxy_slug)),
            h('td', seguro(u.acao)),
            h('td', seguro(txt(u.destino_host, txt(u.ator)))),
            h('td.num', u.latencia_ms !== null && u.latencia_ms !== undefined ? `${num(u.latencia_ms)} ms` : '—'),
            h('td', u.ok ? seloEstado('ok') : seloEstado('erro')))))));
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

    const filtrarLista = () => {
      const termo = filtroTexto.trim().toLowerCase();
      return proxies.filter((p) => {
        if (filtroEstado === 'conectado' && !(p.habilitado !== false && p.estado === 'conectado')) return false;
        if (filtroEstado === 'falha' && !(p.habilitado !== false && (p.estado === 'degradado' || p.estado === 'indisponivel'))) return false;
        if (filtroEstado === 'desligado' && !(p.habilitado === false || p.estado === 'desligado')) return false;
        if (!termo) return true;
        const alvo = [p.nome, p.slug, p.host, p.usuario, p.ultimo_ip_saida, p.pais, p.regiao, p.origem]
          .map((x) => txt(x).toLowerCase())
          .join(' ');
        return alvo.includes(termo);
      });
    };

    const acoesTopo = admin
      ? [
        proxies.length
          ? botao('Exportar', {
            classe: 'pequeno', icone: 'baixar', 'data-acao': 'exportar-proxies',
          }, () => abrirModalExportar(proxies, filtrarLista()))
          : null,
        proxies.length
          ? botao(testandoTodos ? 'Testando…' : 'Testar todos', {
            classe: 'pequeno', disabled: testandoTodos ? true : undefined, 'data-acao': 'testar-todos-proxies',
          }, () => testarTodos())
          : null,
        botao('Conectar provedor', {
          classe: 'pequeno', 'data-acao': 'conectar-provedor-proxy',
        }, () => abrirModalProvedor(null)),
        botao('Adicionar proxy', {
          classe: 'primario', icone: 'novo', 'data-acao': 'adicionar-proxy',
        }, () => abrirModalProxy(null)),
      ]
      : [];

    const cab = cabSecao(
      'Proxies conectados',
      'Saídas SOCKS5/HTTP com IP verificado, latência ao vivo, sincronização de provedores e uso pelos agentes via orq_proxies.',
      ...acoesTopo,
    );
    const kpis = resumoTopo([
      [Number(resumo.conectados || 0), 'Conectadas', 'ok'],
      [comAtencao, 'Com falha', comAtencao > 0 ? 'vez' : ''],
      [Number(resumo.liberados_agentes || 0), 'Para agentes', 'marca'],
      [Number(resumo.total_usos || 0), 'Usos totais', ''],
    ]);

    const gradeWrap = h('div.px-grade-wrap');
    const atualizarGrade = () => {
      const filtrados = filtrarLista();
      const conteudo = proxies.length
        ? (filtrados.length
          ? h('div.n4t-grade', filtrados.map((p) => cartaoProxy(p, admin)))
          : vazioN4('Nenhum proxy corresponde ao filtro', 'Limpe a busca ou troque o estado selecionado para ver todos os proxies conectados.'))
        : vazioN4('Nenhum proxy conectado',
          'Adicione o proxy de uma VPS (SOCKS5/HTTP) ou conecte a Proxy-Seller para que agentes saiam por IPs dedicados sem expor senhas.');
      limpar(gradeWrap, conteudo);
    };

    let barraFiltro = null;
    if (proxies.length >= 2) {
      const buscaInp = h('input.campo.px-filtro-busca', {
        type: 'search',
        value: filtroTexto,
        placeholder: `Filtrar ${proxies.length} proxies por nome, slug, IP ou país…`,
        'aria-label': 'Filtrar proxies',
        'data-campo': 'proxy-filtro-busca',
      });
      buscaInp.addEventListener('input', () => {
        filtroTexto = buscaInp.value;
        atualizarGrade();
      });
      const estSel = seletor('Filtrar por estado', [
        ['todos', `Todos (${proxies.length})`],
        ['conectado', 'Conectados'],
        ['falha', 'Com falha'],
        ['desligado', 'Desligados'],
      ], filtroEstado, { 'data-campo': 'proxy-filtro-estado' });
      estSel.addEventListener('change', () => {
        filtroEstado = estSel.value;
        atualizarGrade();
      });
      barraFiltro = h('div.px-filtros', buscaInp, estSel);
    }

    atualizarGrade();

    limpar(wrap,
      cab,
      kpis,
      blocoProvedores(d, admin),
      barraFiltro,
      gradeWrap,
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
      sincronizando.clear();
      limpar(raiz);
    },
  };
}
