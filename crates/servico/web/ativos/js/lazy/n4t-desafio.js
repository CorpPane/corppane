// Confirmações fortes das telas N4 (EM-T5 / C3-12 / CM-27):
//  - `admin_nivel3`: POST /api/v1/auth/nivel3/desafios → resumo canônico do servidor →
//    Passkey com verificação do usuário (navigator.credentials.get) → .../confirmar.
//  - `titular_reauth`: POST /api/v1/auth/titular/desafios → Passkey, ou senha atual +
//    código do autenticador quando a conta ainda não tem Passkey (só Web/PWA).
// A tela mostra o resumo que o SERVIDOR devolveu (nunca texto montado no JS) e
// devolve só o `desafio_id` confirmado. Senha e código são lidos no envio e zerados.
// WIRE-1b-a (main 4a3afef): o GET do desafio devolve `metodos_aceitos` (passkey sempre; senha_totp só
// no titular; aparelho só com a flag da instalação) e o diálogo oferece só o que vier nessa lista.
// Dúvida: `sessao` vem só no Nível 3 e só para ação que a instalação liberou em
// `[cadernos.c3_pessoas] nivel3_sem_passkey`; aí o diálogo mostra só um botão comum (Aprovar, Virar
// ou Confirmar) que manda `{metodo:"sessao"}`. Sem `sessao`, nada muda.

import { h, botao } from '../dom.js';
import { chamar, novaChave } from '../api.js';
import { abrirDialogo } from '../dialogos.js';
import { seguro, contagem, textoErro, lista, obj, enc } from './n4t-comum.js';

const ROTA = { admin_nivel3: '/api/v1/auth/nivel3/desafios', titular_reauth: '/api/v1/auth/titular/desafios' };

function b64uParaBytes(s) {
  const t = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = t.length % 4 ? '='.repeat(4 - (t.length % 4)) : '';
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesParaB64u(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * `opcoes_webauthn` da etapa 1 do /confirmar (`OpcoesAutenticacaoPasskey`, serde camelCase):
 * { challenge, rpId, userVerification, allowCredentialIds, timeoutMs }, ids em base64url.
 */
export function opcoesPasskey(o) {
  const pk = obj(o);
  return {
    challenge: b64uParaBytes(pk.challenge),
    rpId: pk.rpId || undefined,
    timeout: Number(pk.timeoutMs) || 120000,
    userVerification: 'required',
    allowCredentials: lista(pk.allowCredentialIds).map((c) => ({ type: 'public-key', id: b64uParaBytes(c) })),
  };
}

/** Asserção no formato `RespostaAutenticacaoPasskey` (serde camelCase) da etapa 2. */
async function assinarPasskey(opcoes) {
  if (!globalThis.navigator || !navigator.credentials || typeof navigator.credentials.get !== 'function') {
    throw 'Este navegador não oferece Passkey. Use um aparelho com Passkey cadastrada.';
  }
  const cred = await navigator.credentials.get({ publicKey: opcoesPasskey(opcoes) });
  if (!cred) throw 'A Passkey não respondeu.';
  const r = cred.response;
  return {
    credentialIdB64url: cred.rawId ? bytesParaB64u(cred.rawId) : String(cred.id),
    clientDataJsonB64url: bytesParaB64u(r.clientDataJSON),
    authenticatorDataB64url: bytesParaB64u(r.authenticatorData),
    signatureB64url: bytesParaB64u(r.signature),
  };
}

/**
 * Métodos que o diálogo oferece, a partir de `metodos_aceitos` do GET do desafio. Sem a lista (GET
 * indisponível num servidor antigo), o padrão de antes: Passkey, e senha + código só no titular.
 * `senha_totp` nunca aparece no Nível 3, mesmo que venha. `aparelho` se confirma no aparelho pareado
 * (com DPoP), nunca neste diálogo: só vira um aviso.
 */
export function metodosDoDesafio(tipo, aceitos) {
  const titular = tipo === 'titular_reauth';
  if (!Array.isArray(aceitos)) return { passkey: true, senha: titular, aparelho: false };
  const tem = (m) => aceitos.includes(m);
  return { passkey: tem('passkey'), senha: titular && tem('senha_totp'), aparelho: tem('aparelho') };
}

/** O servidor liberou confirmar só com a sessão (ação em `nivel3_sem_passkey` ou `titular_sem_passkey`). */
export function sessaoAceita(tipo, aceitos) {
  return (tipo === 'admin_nivel3' || tipo === 'titular_reauth')
    && Array.isArray(aceitos)
    && aceitos.includes('sessao');
}

/** Rótulo do botão de confirmar só com a sessão, pela ação do desafio. */
export function rotuloSessao(acaoCodigo) {
  const a = String(acaoCodigo || '');
  if (a === 'agenda.dono_lote') return 'Virar';
  if (a.endsWith('.aprovar') || a.endsWith('.aprovar_lote') || a === 'aprovar_lote') return 'Aprovar';
  return 'Confirmar';
}

/** Mensagens claras para os erros do /confirmar. */
export function textoErroDesafio(e) {
  if (e && e.codigo === 'auth.metodo_aparelho_desligado') return 'A confirmação pelo aparelho está desligada nesta instalação. Use a Passkey.';
  if (e && e.name === 'NotAllowedError') return 'Passkey cancelada ou fora do prazo.';
  return typeof e === 'string' ? e : textoErro(e);
}

/** Interpreta `resumo_canonico` (JSON ou texto livre) em objeto/string. */
function parsearResumo(resumo) {
  if (typeof resumo !== 'string') return resumo;
  try { return JSON.parse(resumo); } catch { return resumo; }
}

/** `resumo_canonico` vem como texto JSON (`{"acao":…,"alvo":{…}}`); vira linhas chave → valor. */
function linhasResumo(resumo, prefixo = '', saida = []) {
  const r = parsearResumo(resumo);
  if (typeof r === 'string') return [[prefixo || 'resumo', r]];
  for (const [k, v] of Object.entries(obj(r))) {
    const nome = prefixo ? `${prefixo} ${k}` : k;
    if (v === null || v === undefined) continue;
    if (Array.isArray(v)) saida.push([nome, v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ')]);
    else if (typeof v === 'object') linhasResumo(v, nome, saida);
    else saida.push([nome, String(v)]);
  }
  return saida;
}

/** Resumo humano curto (1–2 linhas) exibido acima dos detalhes técnicos recolhíveis. */
function resumoHumano(acaoCodigo, resumo) {
  const r = parsearResumo(resumo);
  if (typeof r === 'string' && r.trim()) {
    const txt = r.trim();
    return seguro(txt.length > 160 ? `${txt.slice(0, 159)}…` : txt);
  }
  const o = obj(r);
  const acao = String(o.acao || acaoCodigo || '').trim();
  const alvoObj = obj(o.alvo);
  const partesAlvo = [];
  for (const [k, v] of Object.entries(alvoObj)) {
    if (v === null || v === undefined || v === '') continue;
    if (k === 'operacao' && String(v) === acao) continue;
    const val = Array.isArray(v)
      ? (v.length > 3 ? `${v.length} itens` : v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', '))
      : typeof v === 'object' ? JSON.stringify(v) : String(v);
    partesAlvo.push(`${k.replace(/_/g, ' ')}: ${val}`);
    if (partesAlvo.length >= 2) break;
  }
  const linha = [acao ? `Ação: ${acao}` : '', ...partesAlvo].filter(Boolean).join(' · ');
  if (!linha) return 'Confira os detalhes técnicos abaixo antes de confirmar.';
  return seguro(linha.length > 160 ? `${linha.slice(0, 159)}…` : linha);
}

/** Lista legível do resumo canônico (chaves e valores do servidor, todos revelados). */
function blocoResumo(resumo) {
  return h('dl.no-detalhe.n4t-resumo-acao',
    linhasResumo(resumo).map(([k, v]) => h('div', h('dt', k.replace(/_/g, ' ')), h('dd', seguro(v)))));
}

/**
 * Pede e confirma um desafio (C3-12 de c3_pessoas.rs). `acao` é o corpo do POST de criação, que o
 * servidor lê como `{ acao_codigo, alvo? }` (campo a mais = 400). A resposta é
 * `{ desafio_id, tipo, acao_codigo, resumo_canonico, expira_em }`. A confirmação:
 *  - Passkey em 2 etapas no mesmo /confirmar: `{metodo:"passkey"}` → `opcoes_webauthn` →
 *    `navigator.credentials.get` → `{metodo:"passkey", resposta_webauthn}`;
 *  - titular sem Passkey, só no navegador: `{metodo:"senha_totp", senha, codigo_totp}`.
 * Resolve com o `desafio_id` confirmado, ou null se a pessoa desistir.
 */
export async function obterDesafio(tipo, acao) {
  const rota = ROTA[tipo];
  if (!rota) throw new Error('tipo de desafio desconhecido');
  const { dados } = await chamar(rota, { metodo: 'POST', corpo: obj(acao), chave: novaChave() });
  const d = obj(dados.desafio || dados);
  const id = String(d.desafio_id || '');
  if (!id) throw 'O servidor não devolveu o desafio.';
  // GET do desafio (WIRE-1b-a): `metodos_aceitos`, `acao_hash_sha256` e o resumo. Se falhar, segue
  // com o padrão antigo (o /confirmar continua sendo quem decide).
  let lido = {};
  try { lido = obj((await chamar(`${rota}/${enc(id)}`)).dados); } catch { lido = {}; }
  const metodos = metodosDoDesafio(tipo, lido.metodos_aceitos);
  const soSessao = sessaoAceita(tipo, lido.metodos_aceitos);
  const acaoCodigo = String(lido.acao_codigo || d.acao_codigo || obj(acao).acao_codigo || '');
  const resumo = lido.resumo_canonico !== undefined ? lido.resumo_canonico : d.resumo_canonico;
  const expiraEm = lido.expira_em || d.expira_em;
  const temSenha = metodos.senha;
  const urlConfirmar = `${rota}/${enc(id)}/confirmar`;

  return new Promise((resolver) => {
    let feito = null;
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const senha = h('input.campo', { type: 'password', autocomplete: 'current-password', 'aria-label': 'Senha atual', name: 'senha-atual' });
    const totp = h('input.campo', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', 'aria-label': 'Código do autenticador', name: 'codigo-totp' });

    const mostrarErro = (e) => {
      erro.hidden = false;
      erro.textContent = textoErroDesafio(e);
    };
    const enviar = (corpo) => chamar(urlConfirmar, { metodo: 'POST', corpo, chave: novaChave() });
    const concluir = () => { feito = id; dlg.close(); };

    // Ação liberada sem Passkey: só o botão comum, que manda {metodo:"sessao"}.
    const rotSessao = rotuloSessao(acaoCodigo);
    const btSessao = soSessao ? botao(rotSessao, { classe: 'primario', 'data-acao': 'desafio-sessao' }, async () => {
      erro.hidden = true;
      btSessao.disabled = true;
      btSessao.setAttribute('aria-busy', 'true');
      btSessao.textContent = 'Verificando…';
      try { await enviar({ metodo: 'sessao' }); concluir(); } catch (e) { mostrarErro(e); } finally {
        btSessao.disabled = false;
        btSessao.removeAttribute('aria-busy');
        btSessao.textContent = rotSessao;
      }
    }) : null;

    const rotPasskey = 'Confirmar com Passkey';
    const btPasskey = soSessao || !metodos.passkey ? null : botao(rotPasskey, { classe: 'primario', 'data-acao': 'desafio-passkey' }, async () => {
      erro.hidden = true;
      btPasskey.disabled = true;
      btPasskey.setAttribute('aria-busy', 'true');
      btPasskey.textContent = 'Verificando…';
      try {
        // Etapa 1: o servidor devolve as opções da cerimônia vinculadas a este desafio.
        const { dados: e1 } = await enviar({ metodo: 'passkey' });
        if (!e1 || !e1.opcoes_webauthn) throw 'O servidor não devolveu as opções da Passkey.';
        // Etapa 2: a asserção, uso único.
        btPasskey.textContent = 'Aguardando Passkey…';
        const resposta_webauthn = await assinarPasskey(e1.opcoes_webauthn);
        btPasskey.textContent = 'Verificando…';
        await enviar({ metodo: 'passkey', resposta_webauthn });
        concluir();
      } catch (e) {
        mostrarErro(e);
      } finally {
        btPasskey.disabled = false;
        btPasskey.removeAttribute('aria-busy');
        btPasskey.textContent = rotPasskey;
      }
    });

    const rotSenha = 'Confirmar com senha e código';
    const btSenha = temSenha ? botao(rotSenha, { 'data-acao': 'desafio-senha' }, async () => {
      erro.hidden = true;
      const corpo = { metodo: 'senha_totp', senha: senha.value, codigo_totp: totp.value.trim() };
      senha.value = '';
      totp.value = '';
      btSenha.disabled = true;
      btSenha.setAttribute('aria-busy', 'true');
      btSenha.textContent = 'Verificando…';
      try { await enviar(corpo); concluir(); } catch (e) { mostrarErro(e); } finally {
        btSenha.disabled = false;
        btSenha.removeAttribute('aria-busy');
        btSenha.textContent = rotSenha;
      }
    }) : null;

    const dlg = abrirDialogo({
      titulo: tipo === 'admin_nivel3' ? 'Confirmar ação de administrador' : 'Confirmar que é você',
      classe: 'n4t-dlg',
      corpo: [
        h('p.apoio', soSessao
          ? 'Confira o resumo do que vai acontecer e confirme.'
          : tipo === 'admin_nivel3'
          ? 'Ação de Nível 3: confira o resumo que o servidor montou e confirme com a tua Passkey. Código do autenticador sozinho não vale aqui.'
          : temSenha ? 'Confira o resumo e confirme com a tua Passkey ou, se ainda não tem uma, com a senha atual e o código do autenticador.'
            : 'Confira o resumo e confirme com a tua Passkey.'),
        h('p.n4t-des-resumo', resumoHumano(acaoCodigo, resumo)),
        h('details.n4t-des-tec', h('summary', 'Ver resumo técnico'), blocoResumo(resumo)),
        metodos.aparelho && !soSessao ? h('p.apoio', { 'data-metodo': 'aparelho' }, 'Também dá para confirmar no aparelho pareado, pelo app.') : null,
        !soSessao && !metodos.passkey && !temSenha ? h('p.alerta', 'Nenhum método de confirmação disponível neste navegador.') : null,
        expiraEm ? h('p.apoio', 'Vale por mais ', contagem(expiraEm, () => { erro.hidden = false; erro.textContent = 'O desafio venceu. Feche e tente de novo.'; }), '.') : null,
        temSenha ? h('div.form-grade', h('label.rotulo', 'Senha atual', senha), h('label.rotulo', 'Código do autenticador', totp)) : null,
        erro,
      ],
      rodape: [botao('Cancelar', { 'data-acao': 'desafio-cancelar' }, () => dlg.close()), btSenha, btPasskey, btSessao].filter(Boolean),
      aoFechar: () => resolver(feito),
    });
    // Métodos oferecidos, para o teste e para quem inspeciona a tela.
    dlg.setAttribute('data-metodos', soSessao ? 'sessao'
      : [metodos.passkey && 'passkey', temSenha && 'senha_totp', metodos.aparelho && 'aparelho'].filter(Boolean).join(' '));
    const btPrimario = btSessao || btPasskey || btSenha;
    if (btPrimario && typeof btPrimario.focus === 'function') btPrimario.focus();
  });
}
