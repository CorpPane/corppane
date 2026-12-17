// Segundo passo do login web (C-11 + c3_conta.rs, M1-WIRE-1b-b2): com dois passos ligados,
// `POST /sessao-web/entrar` devolve `{requer_dois_passos, desafio_id, expira_em, metodos}` sem cookie;
// o cookie só sai em `POST /sessao-web/dois-passos/verificar` com `{desafio_id, codigo_totp}` ou
// `{desafio_id, codigo_recuperacao}`. O 429 (teto por IP ou por pessoa+IP) vem com Retry-After: a tela
// diz quanto esperar e trava o botão até lá. Fica fora do pacote inicial (C-33).
import { h, botao } from '../dom.js';
import { api, chamar, ErroApi, mensagemAmigavel } from '../api.js';

const textoErro = (err) => `${mensagemAmigavel(err)}${err instanceof ErroApi && err.codigo ? ` (${err.codigo})` : ''}`;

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

export function opcoesPasskey(o) {
  const pk = o && typeof o === 'object' ? o : {};
  return {
    challenge: b64uParaBytes(pk.challenge),
    rpId: pk.rpId || undefined,
    timeout: Number(pk.timeoutMs) || 120000,
    userVerification: 'required',
    allowCredentials: (Array.isArray(pk.allowCredentialIds) ? pk.allowCredentialIds : []).map((c) => ({ type: 'public-key', id: b64uParaBytes(c) })),
  };
}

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

/** Passo 1: senha. Com dois passos ligados, troca para o formulário do código. */
export async function entrar(form, alerta, pessoa, senha, bt, iniciar) {
  alerta.hidden = true;
  bt.disabled = true;
  try {
    const r = await api.entrar(pessoa.value.trim(), senha.value);
    senha.value = '';
    if (r.dados.requer_dois_passos) segundoPasso(form, alerta, r.dados, iniciar);
    else await iniciar();
  } catch (err) {
    senha.value = '';
    alerta.hidden = false;
    alerta.textContent = err instanceof ErroApi && err.status === 401 ? 'Pessoa ou senha incorretas.' : textoErro(err);
  } finally {
    bt.disabled = false;
  }
}

/** "1 min 05 s" / "40 s". */
export function textoEspera(s) {
  const n = Math.max(1, Math.ceil(Number(s) || 0));
  const m = Math.floor(n / 60);
  return m ? `${m} min ${String(n % 60).padStart(2, '0')} s` : `${n} s`;
}

/** Corpo do verificar: 6 dígitos são TOTP; o resto, código de recuperação. */
export function corpoVerificar(desafioId, codigo) {
  const c = String(codigo || '').replace(/\s+/g, '');
  return /^\d{6}$/.test(c) ? { desafio_id: desafioId, codigo_totp: c } : { desafio_id: desafioId, codigo_recuperacao: c };
}

/** Falhas seguidas que queimam o pedido no c3_conta.rs (a 5ª): dali em diante só a senha de novo. */
export const FALHAS_ATE_QUEIMAR = 5;

/**
 * Troca o formulário de senha pelo do código. `iniciar` abre a sessão quando o cookie chegar. Volta ao
 * formulário de senha: pelo botão "Voltar para a senha" (sempre visível), sozinho quando `expira_em`
 * vence, em 409/410 e depois de FALHAS_ATE_QUEIMAR recusas seguidas (o Rust responde 401 genérico
 * para código errado, pedido vencido e pedido queimado, então a tela não sabe qual foi).
 */
export function segundoPasso(form, alerta, d, iniciar) {
  const metodos = Array.isArray(d.metodos) ? d.metodos : ['totp', 'recuperacao'];
  const aceitaCodigo = metodos.includes('totp') || metodos.includes('recuperacao');
  const aceitaPasskey = metodos.includes('passkey') && Boolean(d.opcoes_webauthn);
  const codigo = aceitaCodigo
    ? h('input.campo.mono', { name: 'codigo-2p', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', spellcheck: 'false', maxlength: '32', 'aria-label': 'Código do autenticador ou de recuperação' })
    : null;
  const bt = aceitaCodigo ? botao('Confirmar', { classe: 'primario', tipo: 'submit', 'data-acao': 'entrar-2p' }) : null;
  const btPasskey = aceitaPasskey
    ? botao('Confirmar com Passkey', { classe: aceitaCodigo ? '' : 'primario', tipo: 'button', 'data-acao': 'entrar-passkey' })
    : null;
  const btVoltar = botao('Voltar para a senha', { classe: 'fantasma', tipo: 'button', 'data-acao': 'voltar-senha' }, () => voltar(''));
  const f2 = h('form.form-grade', { 'aria-label': 'Segundo passo da entrada', 'data-login': 'dois-passos' },
    codigo ? h('label.rotulo', 'Código de 6 dígitos do autenticador (ou um código de recuperação)', codigo) : null,
    bt,
    btPasskey,
    btVoltar,
  );
  let ate = 0;
  let relogio = null;
  let falhas = 0;
  const msVence = Number(d.expira_em) > 0 ? Number(d.expira_em) * 1000 - Date.now() : 0;
  const vence = msVence > 0 ? setTimeout(() => voltar('O pedido de entrada venceu. Entre de novo com a senha.'), Math.min(msVence, 2 ** 31 - 1)) : null;
  const definirTravado = (v) => {
    if (bt) bt.disabled = v;
    if (btPasskey) btPasskey.disabled = v;
  };
  const voltar = (texto) => {
    clearInterval(relogio);
    clearTimeout(vence);
    f2.remove();
    form.hidden = false;
    alerta.hidden = !texto;
    alerta.textContent = texto;
  };
  const travar = (s) => {
    ate = Date.now() + Math.max(1, Number(s) || 60) * 1000;
    definirTravado(true);
    const tic = () => {
      const falta = Math.ceil((ate - Date.now()) / 1000);
      if (falta <= 0) {
        clearInterval(relogio);
        definirTravado(false);
        alerta.textContent = 'Pode tentar de novo.';
        return;
      }
      alerta.textContent = `Muitas tentativas seguidas. Tente de novo em ${textoEspera(falta)}.`;
    };
    alerta.hidden = false;
    clearInterval(relogio);
    tic();
    relogio = setInterval(tic, 1000);
  };
  const enviarVerificacao = async (corpo, msgFalha) => {
    alerta.hidden = true;
    definirTravado(true);
    let travado = false;
    let verificado = false;
    try {
      await chamar('/api/v1/sessao-web/dois-passos/verificar', { metodo: 'POST', corpo });
      verificado = true;
      clearInterval(relogio);
      clearTimeout(vence);
      await iniciar();
    } catch (err) {
      if (verificado) {
        voltar(`Código confirmado, mas não foi possível abrir a sessão: ${textoErro(err)}`);
        return;
      }
      const st = err instanceof ErroApi ? err.status : 0;
      if (st === 429) { travado = true; travar(err.esperarS); return; }
      if (st === 409 || st === 410) { voltar('O pedido de entrada venceu ou foi encerrado. Entre de novo com a senha.'); return; }
      alerta.hidden = false;
      // 401 é genérico no Rust (código errado, pedido vencido ou queimado na 5ª falha).
      if (st === 400 || st === 401 || st === 403) {
        falhas += 1;
        if (falhas >= FALHAS_ATE_QUEIMAR) { voltar('O pedido de entrada expirou ou foi encerrado depois de tentativas erradas. Entre de novo com a senha.'); return; }
        alerta.textContent = msgFalha;
      } else alerta.textContent = textoErro(err);
    } finally {
      if (!travado) definirTravado(false);
    }
  };
  if (codigo) {
    f2.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (Date.now() < ate) return;
      const c = codigo.value;
      codigo.value = '';
      if (!c.trim()) return;
      await enviarVerificacao(corpoVerificar(d.desafio_id, c), 'Código não confere. Confira o autenticador e tente de novo, ou volte para a senha.');
    });
  }
  if (btPasskey) {
    btPasskey.addEventListener('click', async () => {
      if (Date.now() < ate) return;
      alerta.hidden = true;
      definirTravado(true);
      let resposta_webauthn;
      try {
        resposta_webauthn = await assinarPasskey(d.opcoes_webauthn);
      } catch (err) {
        definirTravado(false);
        alerta.hidden = false;
        alerta.textContent = typeof err === 'string'
          ? err
          : (err && err.name === 'NotAllowedError' ? 'Passkey cancelada ou fora do prazo.' : textoErro(err));
        return;
      }
      await enviarVerificacao(
        { desafio_id: d.desafio_id, webauthn_desafio_id: d.webauthn_desafio_id, resposta_webauthn },
        'Passkey recusada. Tente novamente ou volte para a senha.',
      );
    });
  }
  form.hidden = true;
  form.after(f2);
  if (codigo) codigo.focus();
  else if (btPasskey) btPasskey.focus();
  return f2;
}
