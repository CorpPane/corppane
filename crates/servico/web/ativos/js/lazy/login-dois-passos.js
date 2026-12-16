// Segundo passo do login web (C-11 + c3_conta.rs, M1-WIRE-1b-b2): com dois passos ligados,
// `POST /sessao-web/entrar` devolve `{requer_dois_passos, desafio_id, expira_em, metodos}` sem cookie;
// o cookie só sai em `POST /sessao-web/dois-passos/verificar` com `{desafio_id, codigo_totp}` ou
// `{desafio_id, codigo_recuperacao}`. O 429 (teto por IP ou por pessoa+IP) vem com Retry-After: a tela
// diz quanto esperar e trava o botão até lá. Fica fora do pacote inicial (C-33).
import { h, botao } from '../dom.js';
import { api, chamar, ErroApi, mensagemAmigavel } from '../api.js';

const textoErro = (err) => `${mensagemAmigavel(err)}${err instanceof ErroApi && err.codigo ? ` (${err.codigo})` : ''}`;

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
  const codigo = h('input.campo.mono', { name: 'codigo-2p', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', spellcheck: 'false', maxlength: '32', 'aria-label': 'Código do autenticador ou de recuperação' });
  const bt = botao('Confirmar', { classe: 'primario', tipo: 'submit', 'data-acao': 'entrar-2p' });
  const btVoltar = botao('Voltar para a senha', { classe: 'fantasma', tipo: 'button', 'data-acao': 'voltar-senha' }, () => voltar(''));
  const f2 = h('form.form-grade', { 'aria-label': 'Segundo passo da entrada', 'data-login': 'dois-passos' },
    h('label.rotulo', 'Código de 6 dígitos do autenticador (ou um código de recuperação)', codigo),
    bt,
    btVoltar,
  );
  let ate = 0;
  let relogio = null;
  let falhas = 0;
  const msVence = Number(d.expira_em) > 0 ? Number(d.expira_em) * 1000 - Date.now() : 0;
  const vence = msVence > 0 ? setTimeout(() => voltar('O pedido de entrada venceu. Entre de novo com a senha.'), Math.min(msVence, 2 ** 31 - 1)) : null;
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
    bt.disabled = true;
    const tic = () => {
      const falta = Math.ceil((ate - Date.now()) / 1000);
      if (falta <= 0) {
        clearInterval(relogio);
        bt.disabled = false;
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
  f2.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (Date.now() < ate) return;
    const c = codigo.value;
    codigo.value = '';
    if (!c.trim()) return;
    alerta.hidden = true;
    bt.disabled = true;
    let travado = false;
    let verificado = false;
    try {
      await chamar('/api/v1/sessao-web/dois-passos/verificar', { metodo: 'POST', corpo: corpoVerificar(d.desafio_id, c) });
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
        alerta.textContent = 'Código não confere. Confira o autenticador e tente de novo, ou volte para a senha.';
      } else alerta.textContent = textoErro(err);
    } finally {
      if (!travado) bt.disabled = false;
    }
  });
  form.hidden = true;
  form.after(f2);
  codigo.focus();
  return f2;
}
