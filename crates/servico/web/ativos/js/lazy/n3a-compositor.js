// N3-A · compositor avançado, usado pela Conversa e pela Caixa (W-79, W-80, EM-N3b/EM-T8).
// Paleta "/" (Comandos, Skills ativas, Prompts prontos) e "@" (arquivos e colegas), interceptação de
// segredo colado (CONV-24), anexos por upload resumível (/api/v1/uploads, fatias <= 8 MiB, até 10 x 100 MiB)
// e agendamento inline (POST /api/v1/agenda/agendados, de_agente: false).
// CSP C-8 / Trusted Types: só h() e textContent; nenhum estilo inline; nada de HTML cru.

import { h, botao, limpar } from '../dom.js';
import { api, chamar, cabecalhosAuth, novaChave, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { estado, emitir, ouvir, souAdmin, logado, aindaValido, ehSoApps } from '../estado.js';
import { txt, bytes } from '../util.js';
import { acharSegredos, garantirCssMascara } from './n3a-mascara-segredo.js';

export { acharSegredos };

export const MAX_ANEXOS = 10;
export const MAX_ANEXO_BYTES = 100 * 1024 * 1024;
export const FATIA_MAX = 8 * 1024 * 1024;
export const MAX_ITENS_PALETA = 40;
/** "@" (#105534): arquivos pela busca da área a partir de 2 letras, com a mesma espera da árvore (arvore-vps.js). */
export const MIN_BUSCA_ARQUIVOS = 2;
export const DEBOUNCE_ARQUIVOS_MS = 180;
const LIMITE_ARQUIVOS = 200; // teto de `limite` em arquivos/buscar (1..200)
const TETO_BUSCAS_GUARDADAS = 30;

/** Folha de estilo do N3-A (uma vez por página). */
/** Põe `no` antes de `ref` dentro de `pai`; sem `ref` (ou DOM sem before/insertBefore), no fim. */
export function inserirAntes(pai, no, ref) {
  if (ref && ref.parentNode === pai) {
    if (typeof ref.before === 'function') return ref.before(no);
    if (typeof pai.insertBefore === 'function') return pai.insertBefore(no, ref);
  }
  return pai.append(no);
}

export function garantirCss() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a')) return;
  const link = h('link', { id: 'css-lazy-n3a', rel: 'stylesheet', href: new URL('../../css/lazy/n3a.css', import.meta.url).href });
  if (document.head) document.head.append(link);
}

// ---------------------------------------------------------------------------
// CONV-24: proteção de segredos no envio, diálogo /segredo e alerta ao vivo.
// Detecção linear O(n) e máscara inline vivem em `n3a-mascara-segredo.js`.
// O valor nunca vai para console, armazenamento, data-* ou telemetria.
// ---------------------------------------------------------------------------
const RE_NOME_CHAVE = /^[A-Z0-9_]{2,64}$/;

const MODELOS_USO = Object.freeze({
  intermediado: { tipo: 'api', uso: 'intermediado', rotulo: 'Só no servidor — API / conector (padrão seguro)' },
  processo: { tipo: 'env', uso: 'processo', rotulo: 'Variável em comando (orq-chave)' },
  senha: { tipo: 'senha', uso: 'intermediado', rotulo: 'Senha de site (só navegador, nunca vai a comando)' },
});

async function aplicarModeloChave({ id, escopo, modo, alvos = [], obterDesafio }) {
  const alvosLimpos = Array.isArray(alvos) ? alvos.map((x) => String(x || '').trim()).filter(Boolean) : [];
  if (!id || (modo === 'intermediado' && !alvosLimpos.length)) return true;
  const spec = MODELOS_USO[modo] || MODELOS_USO.intermediado;
  const areaId = estado.areaAtiva || null;
  const alvo = { chave_id: id, tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos, area_id: areaId };
  const desafio = await obterDesafio(escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3', {
    acao_codigo: 'conexoes.chaves.modelo',
    alvo,
  });
  if (!desafio) return false;
  await chamar(`/api/v1/conexoes/chaves/${enc(id)}/modelo`, {
    metodo: 'PUT',
    corpo: { tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos, area_id: areaId, desafio_id: desafio },
    chave: novaChave(),
  });
  return true;
}

async function criarCofrePessoalRapido({ obter } = {}) {
  const obterDesafio = obter || (await import('./n4t-desafio.js')).obterDesafio;
  const alvo = { nome: 'Cofre pessoal', provedor: 'local_hkdf', escopo: 'pessoal', lista_acesso: [] };
  const desafio = await obterDesafio('titular_reauth', { acao_codigo: 'conexoes.cofres.criar', alvo });
  if (!desafio) return null;
  const { dados } = await chamar('/api/v1/conexoes/cofres', {
    metodo: 'POST',
    corpo: { ...alvo, desafio_id: desafio },
    chave: novaChave(),
  });
  return (dados && dados.cofre) || null;
}

/**
 * CONV-24: antes de enviar, procura segredo. Sem achado → devolve o texto igual.
 * Com achado → diálogo: "Guardar no cofre e enviar referência" (recomendado) ou
 * "Enviar mesmo assim" (com confirmação consciente). Cancelar → null.
 * `obter`: cerimônia do desafio (padrão: `obterDesafio` de n4t-desafio.js; o teste injeta a do mundo).
 */
export async function protegerSegredos(texto, { obter } = {}) {
  const achados = acharSegredos(texto);
  if (!achados.length) return texto;
  garantirCss();
  garantirCssMascara();
  return new Promise((resolver) => {
    let resultado = null;
    const linhas = achados.map((a, i) => {
      const campo = h('input.campo.mono', { type: 'text', value: sugerirNome(a, i, achados), maxlength: '64', 'aria-label': `Nome da chave ${i + 1}`, autocomplete: 'off', spellcheck: 'false' });
      const previa = h('span.mono.n3a-seg-previa', mascarar(texto.slice(a.ini, a.fim)));
      return { a, campo, el: h('li.n3a-seg-item', h('span.selo.vez', txt(a.tipo)), previa, h('label.n3a-campo', h('span', 'Nome no cofre'), campo)) };
    });
    const selCofre = h('select.campo', { 'aria-label': 'Cofre', 'data-campo': 'cofre' }, h('option', { value: '' }, 'Carregando cofres…'));
    const cofres = new Map();
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const btCriarCofre = botao('Criar cofre pessoal', { classe: 'fantasma pequeno', hidden: true, 'data-acao': 'segredo-criar-cofre' }, async () => {
      erro.hidden = true;
      btCriarCofre.disabled = true;
      try {
        const criado = await criarCofrePessoalRapido({ obter });
        if (criado) await carregarCofres(selCofre, cofres, btCriarCofre, criado.id);
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `Não deu para criar o cofre: ${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btCriarCofre.disabled = false;
      }
    });
    carregarCofres(selCofre, cofres, btCriarCofre);
    const selUso = h('select.campo', { 'aria-label': 'Como o agente usa', 'data-campo': 'uso' },
      Object.entries(MODELOS_USO).map(([k, v]) => h('option', { value: k }, v.rotulo)));
    const avisoProc = h('p.n3a-seg-aviso-proc', { hidden: true },
      'Com orq-chave, o processo filho recebe a variável no ambiente; um agente com shell consegue ler o valor. Bloqueado quando a conversa leu dado externo.');
    selUso.addEventListener('change', () => { avisoProc.hidden = selUso.value !== 'processo'; });
    const ciente = h('input', { type: 'checkbox', id: 'n3a-seg-ciente' });
    const btMesmo = botao('Enviar mesmo assim', { classe: 'perigo', disabled: true, 'data-acao': 'segredo-enviar-mesmo' }, () => {
      resultado = texto;
      dlg.close();
    });
    ciente.addEventListener('change', () => {
      btMesmo.disabled = !ciente.checked;
    });
    const btCofre = botao('Guardar no cofre e enviar referência', { classe: 'primario', 'data-acao': 'segredo-cofre' }, async () => {
      erro.hidden = true;
      const nomes = linhas.map((l) => l.campo.value.trim());
      const ruim = nomes.findIndex((n) => !RE_NOME_CHAVE.test(n));
      if (ruim >= 0) {
        erro.hidden = false;
        erro.textContent = `Nome inválido na chave ${ruim + 1}: use só A-Z, 0-9 e _ (2 a 64).`;
        linhas[ruim].campo.focus();
        return;
      }
      const cofre = cofres.get(selCofre.value);
      if (!cofre) {
        erro.hidden = false;
        erro.textContent = 'Escolha o cofre onde a chave vai ficar.';
        selCofre.focus();
        return;
      }
      btCofre.disabled = true;
      try {
        // grava cada valor direto no cofre (no-store no servidor); o texto leva só <NOME>.
        // c5_cofres.rs CorpoCriarChave (deny_unknown_fields): { nome, escopo, cofre_id, valor, desafio_id }.
        // Prova por chave: ação `conexoes.chaves.criar`, alvo { nome, escopo, cofre_id, dono_ou_app_id: null }
        // (nunca o valor); escopo pessoal pede o titular, o resto Nível 3 de administrador.
        const obterDesafio = obter || (await import('./n4t-desafio.js')).obterDesafio;
        const modoUso = selUso.value || 'intermediado';
        for (let i = 0; i < linhas.length; i++) {
          const alvo = { nome: nomes[i], escopo: cofre.escopo, cofre_id: cofre.id, dono_ou_app_id: null };
          const desafio = await obterDesafio(cofre.escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3', { acao_codigo: 'conexoes.chaves.criar', alvo });
          if (!desafio) return;
          const corpo = { nome: nomes[i], escopo: cofre.escopo, cofre_id: cofre.id, valor: texto.slice(linhas[i].a.ini, linhas[i].a.fim), desafio_id: desafio };
          const resp = await chamar('/api/v1/conexoes/chaves', { metodo: 'POST', corpo, chave: novaChave() });
          const idCriada = resp && resp.dados && resp.dados.chave && resp.dados.chave.id;
          if (modoUso !== 'intermediado' && idCriada) {
            try {
              const okMod = await aplicarModeloChave({ id: idCriada, escopo: cofre.escopo, modo: modoUso, obterDesafio });
              if (!okMod) avisar(`Chave ${nomes[i]} guardada no cofre (uso padrão intermediado). Ajuste o modo em Conexões se precisar.`, true);
            } catch {
              avisar(`Chave ${nomes[i]} guardada no cofre (uso padrão intermediado); não foi possível aplicar o modo agora.`, true);
            }
          }
        }
        let novo = '';
        let ult = 0;
        linhas.forEach((l, i) => {
          novo += `${texto.slice(ult, l.a.ini)}<${nomes[i]}>`;
          ult = l.a.fim;
        });
        resultado = novo + texto.slice(ult);
        dlg.close();
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `Não deu para guardar no cofre: ${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btCofre.disabled = false;
      }
    });
    const dlg = abrirDialogo({
      titulo: 'Parece que tem uma chave secreta no texto',
      classe: 'n3a-dlg-segredo',
      corpo: [
        h('p', 'O envio ficou parado aqui no aparelho. Guardar no cofre troca o valor por uma referência, e o valor nunca entra no histórico da conversa.'),
        h('ul.n3a-seg-lista', linhas.map((l) => l.el)),
        h('label.n3a-campo', h('span', 'Cofre'), h('div.n3a-seg-cofre-linha', selCofre, btCriarCofre)),
        h('label.n3a-campo', h('span', 'Como o agente usa'), selUso),
        avisoProc,
        erro,
        h('label.n3a-ciente', ciente, h('span', 'Entendo que, enviando mesmo assim, o valor fica no histórico da conversa.')),
      ],
      rodape: [botao('Cancelar', { 'data-acao': 'segredo-cancelar' }, () => dlg.close()), btMesmo, btCofre],
      aoFechar: () => resolver(resultado),
    });
    setTimeout(() => btCofre.focus(), 0);
  });
}

function sugerirNome(achado, i, todos) {
  const base = (achado && achado.nomeSugerido && RE_NOME_CHAVE.test(achado.nomeSugerido))
    ? achado.nomeSugerido
    : (achado && achado.tipo) || 'SEGREDO';
  const iguais = todos.filter((x) => {
    const xb = (x && x.nomeSugerido && RE_NOME_CHAVE.test(x.nomeSugerido)) ? x.nomeSugerido : (x && x.tipo) || 'SEGREDO';
    return xb === base;
  }).length;
  return iguais > 1 ? `${base.slice(0, 58)}_${i + 1}`.slice(0, 64) : base.slice(0, 64);
}

/** Mostra só o começo e o fim (o valor inteiro nunca vai para o DOM). */
export function mascarar(v) {
  const s = String(v || '');
  if (s.length <= 10) return '•'.repeat(s.length);
  return `${s.slice(0, 4)}…${s.slice(-2)} (${s.length} caracteres)`;
}

/**
 * Cofres onde a pessoa pode gravar (CofreMetadados): cofres locais e Proton Pass (que cria o item
 * direto no Proton Pass e guarda só a referência `pass://…` no CorpPane). Outros externos ainda
 * ficam de fora (501). Para quem não administra, só os pessoais (`acesso.requer_nivel3_admin`).
 */
export function cofresGravaveis(lista, admin) {
  return (Array.isArray(lista) ? lista : []).filter((c) => {
    if (!c || typeof c.id !== 'string' || !c.id) return false;
    const prov = txt(c.provedor, 'local_hkdf');
    if (prov !== 'local_hkdf' && prov !== 'proton_pass') return false;
    return ['pessoal', 'time', 'restrito'].includes(c.escopo) && (admin || c.escopo === 'pessoal');
  });
}

async function carregarCofres(sel, mapa, btCriar = null, selecionarId = '') {
  let lista = [];
  let preferidoId = '';
  try {
    const { dados } = await chamar('/api/v1/conexoes/cofres');
    lista = cofresGravaveis(dados.cofres, souAdmin());
    preferidoId = txt(dados && dados.cofre_preferido_id);
  } catch {
    lista = [];
  }
  mapa.clear();
  limpar(sel);
  if (!lista.length) {
    sel.append(h('option', { value: '' }, 'Nenhum cofre disponível'));
    if (btCriar) btCriar.hidden = false;
  } else {
    if (btCriar) btCriar.hidden = true;
    for (const c of lista) {
      const prov = txt(c.provedor, 'local_hkdf');
      mapa.set(c.id, { id: c.id, escopo: c.escopo, provedor: prov });
      const nomeBase = txt(c.nome, c.id);
      const sufProv = prov === 'proton_pass' && !/proton/i.test(nomeBase) ? ' · Proton Pass' : '';
      const sufEsc = c.escopo === 'pessoal' ? ' (só você)' : '';
      const sufPref = preferidoId && c.id === preferidoId ? ' · Preferido' : '';
      sel.append(h('option', { value: c.id }, `${nomeBase}${sufProv}${sufEsc}${sufPref}`));
    }
    const alvo = selecionarId && mapa.has(selecionarId)
      ? selecionarId
      : (preferidoId && mapa.has(preferidoId) ? preferidoId : '');
    if (alvo) sel.value = alvo;
  }
}

/**
 * Diálogo seguro para guardar qualquer credencial/senha/dado sensível (mesmo sem formato fixo)
 * direto no cofre ou citar uma chave já guardada, inserindo só `<NOME>` no compositor.
 */
export function dialogoSegredo({ campo, aoInserir, obter, abaInicial = 'novo' } = {}) {
  garantirCss();
  garantirCssMascara();
  return new Promise((resolver) => {
    let escolhido = null;
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    let aba = abaInicial === 'usar' ? 'usar' : 'novo';

    // --- Aba 1: Guardar novo segredo ---
    const campoNome = h('input.campo.mono', {
      type: 'text',
      placeholder: 'EX: SENHA_PAINEL ou STRIPE_KEY',
      maxlength: '64',
      'aria-label': 'Nome no cofre',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    const campoValor = h('input.campo.mono', {
      type: 'password',
      placeholder: 'Cole ou digite o segredo aqui',
      maxlength: '16384',
      'aria-label': 'Valor secreto',
      autocomplete: 'new-password',
      spellcheck: 'false',
    });
    const btVerValor = botao('', {
      classe: 'fantasma icone',
      icone: 'olho',
      rotuloAria: 'Mostrar valor enquanto digita',
      'aria-pressed': 'false',
      'data-acao': 'segredo-ver-valor',
    }, () => {
      const visivel = campoValor.type === 'text';
      campoValor.type = visivel ? 'password' : 'text';
      btVerValor.setAttribute('aria-pressed', visivel ? 'false' : 'true');
      btVerValor.setAttribute('aria-label', visivel ? 'Mostrar valor enquanto digita' : 'Ocultar valor');
    });
    const selCofre = h('select.campo', { 'aria-label': 'Cofre', 'data-campo': 'cofre' }, h('option', { value: '' }, 'Carregando cofres…'));
    const cofres = new Map();
    const btCriarCofre = botao('Criar cofre pessoal', { classe: 'fantasma pequeno', hidden: true, 'data-acao': 'segredo-criar-cofre' }, async () => {
      erro.hidden = true;
      btCriarCofre.disabled = true;
      try {
        const criado = await criarCofrePessoalRapido({ obter });
        if (criado) await carregarCofres(selCofre, cofres, btCriarCofre, criado.id);
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `Não deu para criar o cofre: ${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btCriarCofre.disabled = false;
      }
    });
    carregarCofres(selCofre, cofres, btCriarCofre);
    const selUso = h('select.campo', { 'aria-label': 'Como o agente usa', 'data-campo': 'uso' },
      Object.entries(MODELOS_USO).map(([k, v]) => h('option', { value: k }, v.rotulo)));
    const campoAlvos = h('input.campo.mono', {
      type: 'text',
      placeholder: 'api.servico.com (URL completa, separadas por vírgula, opcional)',
      maxlength: '1000',
      'aria-label': 'Alvos / URLs permitidos (opcional)',
      'data-campo': 'alvos',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    const avisoProc = h('p.n3a-seg-aviso-proc', { hidden: true },
      'Com orq-chave, o processo filho recebe a variável no ambiente; um agente com shell consegue ler o valor. Bloqueado quando a conversa leu dado externo.');
    selUso.addEventListener('change', () => { avisoProc.hidden = selUso.value !== 'processo'; });

    const painelNovo = h('div.n3a-dlg-cofre-painel', { role: 'tabpanel', 'data-painel': 'novo' },
      h('p.apoio', 'O valor vai direto e cifrado para o cofre (ou salvo como item no Proton Pass); no texto do chat entra só a referência <NOME>, fora do histórico e da IA.'),
      h('label.n3a-campo', h('span', 'Nome no cofre (A-Z, 0-9 e _)'), campoNome),
      h('label.n3a-campo', h('span', 'Valor secreto (ou pass://… no Proton Pass)'), h('div.n3a-seg-valor-linha', campoValor, btVerValor)),
      h('label.n3a-campo', h('span', 'Cofre'), h('div.n3a-seg-cofre-linha', selCofre, btCriarCofre)),
      h('label.n3a-campo', h('span', 'Como o agente usa'), selUso),
      h('label.n3a-campo', h('span', 'Alvos permitidos (URLs, opcional)'), campoAlvos),
      avisoProc);

    // --- Aba 2: Citar chave existente ---
    const campoBusca = h('input.campo', { type: 'search', placeholder: 'Filtrar chaves do cofre…', 'aria-label': 'Filtrar chaves do cofre' });
    const ulChaves = h('ul.n3a-cofre-lista', { 'aria-label': 'Chaves no cofre' }, h('li.apoio', 'Carregando chaves…'));
    let chavesCarregadas = null;

    const finalizarComNome = (nome) => {
      escolhido = nome;
      campoValor.value = '';
      if (campo) {
        inserirNoCursor(campo, `<${nome}>`);
        campo.focus();
      }
      if (typeof aoInserir === 'function') aoInserir(nome);
      dlg.close();
    };

    const desenharChaves = () => {
      const q = campoBusca.value.trim().toLowerCase();
      const itens = (chavesCarregadas || []).filter((c) => c && c.nome
        && (!q || c.nome.toLowerCase().includes(q) || txt(c.servico).toLowerCase().includes(q)));
      if (!itens.length) {
        limpar(ulChaves, h('li.apoio', chavesCarregadas && chavesCarregadas.length ? 'Nenhuma chave com esse filtro.' : 'Nenhuma chave cadastrada ainda.'));
        return;
      }
      limpar(ulChaves, itens.map((c) => h('li',
        h('button.n3a-cofre-item', {
          type: 'button',
          'data-chave-nome': c.nome,
          on: { click: () => finalizarComNome(c.nome) },
        },
        h('span.n3a-cofre-item-nome', `<${c.nome}>`),
        h('span.n3a-cofre-item-meta', [c.sufixo_mascarado, c.tipo, c.uso].filter(Boolean).join(' · ') || 'no cofre')))));
    };
    campoBusca.addEventListener('input', desenharChaves);

    const carregarChaves = async () => {
      if (chavesCarregadas !== null) return desenharChaves();
      try {
        const { dados } = await chamar('/api/v1/conexoes/chaves');
        chavesCarregadas = Array.isArray(dados && dados.chaves) ? dados.chaves : [];
      } catch {
        chavesCarregadas = [];
      }
      desenharChaves();
    };

    const painelUsar = h('div.n3a-dlg-cofre-painel', { role: 'tabpanel', 'data-painel': 'usar', hidden: true },
      h('p.apoio', 'Só nomes e sufixos mascarados aparecem aqui — nenhum segredo sai do servidor.'),
      campoBusca,
      ulChaves);

    const btGuardar = botao('Guardar no cofre e citar', { classe: 'primario', 'data-acao': 'segredo-guardar-novo' }, async () => {
      erro.hidden = true;
      const nome = campoNome.value.trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
      campoNome.value = nome;
      if (!RE_NOME_CHAVE.test(nome)) {
        erro.hidden = false;
        erro.textContent = 'Nome inválido: use só A-Z, 0-9 e _ (2 a 64 caracteres).';
        campoNome.focus();
        return;
      }
      const valor = campoValor.value;
      if (!valor || !valor.trim()) {
        erro.hidden = false;
        erro.textContent = 'Informe o valor secreto.';
        campoValor.focus();
        return;
      }
      const cofre = cofres.get(selCofre.value);
      if (!cofre) {
        erro.hidden = false;
        erro.textContent = 'Escolha (ou crie) o cofre onde o segredo vai ficar.';
        selCofre.focus();
        return;
      }
      btGuardar.disabled = true;
      try {
        const obterDesafio = obter || (await import('./n4t-desafio.js')).obterDesafio;
        const alvo = { nome, escopo: cofre.escopo, cofre_id: cofre.id, dono_ou_app_id: null };
        const desafio = await obterDesafio(cofre.escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3', { acao_codigo: 'conexoes.chaves.criar', alvo });
        if (!desafio) return;
        const resp = await chamar('/api/v1/conexoes/chaves', {
          metodo: 'POST',
          corpo: { nome, escopo: cofre.escopo, cofre_id: cofre.id, valor, desafio_id: desafio },
          chave: novaChave(),
        });
        const idCriada = resp && resp.dados && resp.dados.chave && resp.dados.chave.id;
        const modoUso = selUso.value || 'intermediado';
        const alvos = campoAlvos.value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
        let avisoExtra = false;
        if ((modoUso !== 'intermediado' || alvos.length > 0) && idCriada) {
          try {
            const okMod = await aplicarModeloChave({ id: idCriada, escopo: cofre.escopo, modo: modoUso, alvos, obterDesafio });
            if (!okMod) avisoExtra = true;
          } catch {
            avisoExtra = true;
          }
        }
        avisar(avisoExtra
          ? `Chave ${nome} guardada no cofre (uso padrão intermediado); ajuste o modo em Conexões se precisar.`
          : `Chave ${nome} guardada no cofre. Só a referência entrou no texto.`, avisoExtra);
        finalizarComNome(nome);
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `Não deu para guardar no cofre: ${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btGuardar.disabled = false;
      }
    });

    const btAbaNovo = botao('Guardar novo segredo', { classe: 'fantasma pequeno', role: 'tab', 'aria-selected': 'true', 'data-aba': 'novo' }, () => trocarAba('novo'));
    const btAbaUsar = botao('Usar chave do cofre', { classe: 'fantasma pequeno', role: 'tab', 'aria-selected': 'false', 'data-aba': 'usar' }, () => trocarAba('usar'));

    const trocarAba = (nova) => {
      aba = nova;
      erro.hidden = true;
      btAbaNovo.setAttribute('aria-selected', nova === 'novo' ? 'true' : 'false');
      btAbaUsar.setAttribute('aria-selected', nova === 'usar' ? 'true' : 'false');
      painelNovo.hidden = nova !== 'novo';
      painelUsar.hidden = nova !== 'usar';
      btGuardar.hidden = nova !== 'novo';
      if (nova === 'usar') {
        carregarChaves();
        setTimeout(() => campoBusca.focus(), 0);
      } else {
        setTimeout(() => campoNome.focus(), 0);
      }
    };

    const dlg = abrirDialogo({
      titulo: 'Segredo no cofre',
      classe: 'n3a-dlg-segredo',
      corpo: [
        h('div.n3a-dlg-cofre-tabs', { role: 'tablist', 'aria-label': 'Modo do segredo' }, btAbaNovo, btAbaUsar),
        painelNovo,
        painelUsar,
        erro,
      ],
      rodape: [botao('Cancelar', { 'data-acao': 'segredo-cancelar' }, () => { campoValor.value = ''; dlg.close(); }), btGuardar],
      aoFechar: () => {
        campoValor.value = '';
        resolver(escolhido);
      },
    });
    trocarAba(aba);
  });
}

/**
 * Faixa discreta ao vivo acima do compositor quando o texto digitado/colado contém um segredo.
 * Permite guardar no cofre antes mesmo de clicar em Enviar (sem interromper a digitação).
 */
export function ligarAlertaSegredo(campo, pai, { antesDe = null, obter } = {}) {
  if (!campo || !pai) return { atualizar() {}, desligar() {} };
  garantirCssMascara();
  const txtAviso = h('span.n3a-alerta-segredo-txt');
  const btGuardar = botao('Guardar no cofre agora', { classe: 'pequeno primario', 'data-acao': 'alerta-guardar-cofre' }, async () => {
    const bruto = campo.value;
    if (!bruto) return;
    const protegido = await protegerSegredos(bruto, { obter });
    if (protegido !== null && protegido !== bruto) {
      campo.value = protegido;
      campo.dispatchEvent(new Event('input', { bubbles: true }));
      avisar('Segredo guardado no cofre e trocado por referência no rascunho.');
    }
    atualizar();
  });
  const faixa = h('div.n3a-alerta-segredo', { role: 'status', 'aria-live': 'polite', hidden: true, 'data-alerta-segredo': '1' }, txtAviso, btGuardar);
  inserirAntes(pai, faixa, antesDe || pai.firstChild);

  let timer = null;
  const atualizar = () => {
    const achados = acharSegredos(campo.value);
    if (!achados.length) {
      faixa.hidden = true;
      return;
    }
    const n = achados.length;
    txtAviso.textContent = n === 1
      ? '1 segredo detectado no rascunho — guarde no cofre para não entrar no histórico nem ir para a IA.'
      : `${n} segredos detectados no rascunho — guarde no cofre para não entrarem no histórico nem irem para a IA.`;
    faixa.hidden = false;
  };
  const agendar = () => {
    clearTimeout(timer);
    timer = setTimeout(atualizar, 180);
  };
  const aoColar = () => {
    clearTimeout(timer);
    timer = setTimeout(atualizar, 0);
  };
  campo.addEventListener('input', agendar);
  campo.addEventListener('paste', aoColar);
  if (campo.value) atualizar();
  return {
    el: faixa,
    atualizar,
    desligar() {
      clearTimeout(timer);
      if (typeof campo.removeEventListener === 'function') {
        campo.removeEventListener('input', agendar);
        campo.removeEventListener('paste', aoColar);
      }
      faixa.remove();
    },
  };
}

// ---------------------------------------------------------------------------
// Paleta "/" e "@" (W-80 + EM-T8). Navegável por setas, Enter/Tab, Esc.
// ---------------------------------------------------------------------------
export class Paleta {
  /**
   * @param {HTMLTextAreaElement} texto
   * @param {HTMLElement} menu  <ul role="listbox"> já no DOM (classe comandos-menu)
   * @param {{ comandos: () => any[], prefixoId: string }} o
   */
  constructor(texto, menu, o) {
    this.texto = texto;
    this.menu = menu;
    this.o = o;
    this.skills = null;
    this.prompts = null;
    this.citaveis = null;
    this.token = null;
    this.ver = 0;
    const limparCache = () => { this.prompts = null; };
    ouvir('ideias-paleta-mudou', limparCache);
    ouvir('area-trocada', () => { this.prompts = null; this.citaveis = null; });
    ouvir('estado-limpo', () => { this.prompts = null; this.skills = null; this.citaveis = null; });
    ouvir('n4t-evento', (ev) => {
      if (!ev || typeof ev.nome !== 'string') return;
      if (ev.nome === 'ideia.alterada' || ev.nome === 'ideia.brainstorming') this.prompts = null;
      if (ev.nome.startsWith('publicado.')) this.citaveis = null;
    });
  }

  /** Token sob o cursor: "/xx" no começo da linha ou depois de espaço; "@xx" depois de espaço. */
  tokenAtual() {
    const v = this.texto.value;
    const pos = typeof this.texto.selectionStart === 'number' ? this.texto.selectionStart : v.length;
    const ini = v.lastIndexOf('\n', pos - 1) + 1;
    const linha = v.slice(ini, pos);
    const m = /(^|\s)([/@])([^\s/@]{0,64})$/.exec(linha);
    if (!m) return null;
    const ti = ini + m.index + m[1].length;
    return { ini: ti, fim: pos, tipo: m[2], prefixo: m[3] };
  }

  fechar() {
    this.ver++; // resposta ainda em voo (busca de arquivos com espera) não reabre a paleta fechada
    this.menu.hidden = true;
    this.menu.replaceChildren();
    this.texto.setAttribute('aria-expanded', 'false');
    this.texto.removeAttribute('aria-activedescendant');
    this.token = null;
  }

  /** W-95: limpa caches em memória (skills, prompts, arquivos citáveis e equipe) ao sair/401. */
  zerar() {
    this.ver++;
    if (this.ctlArq) this.ctlArq.abort();
    this.skills = null;
    this.prompts = null;
    this.citaveis = null;
    this.citaveisArea = '';
    this.fechar();
  }

  aberta() {
    return !this.menu.hidden;
  }

  async atualizar() {
    const t = this.tokenAtual();
    if (!t) return this.fechar();
    this.token = t;
    const ver = ++this.ver;
    const vivo = () => ver === this.ver;
    // "@": os colegas aparecem na hora; a busca de arquivos (espera entre teclas + servidor) redesenha ao chegar
    const grupos = t.tipo === '/'
      ? await this.gruposBarra(t.prefixo)
      : await this.gruposArroba(t.prefixo, vivo, (parcial) => { if (vivo()) this.mostrar(parcial, true); });
    if (!vivo()) return;
    this.mostrar(grupos);
  }

  /** Desenha os grupos. Vazio fecha; vazio provisório (arquivos ainda a caminho) deixa a lista como está. */
  mostrar(grupos, provisorio = false) {
    const total = grupos.reduce((n, g) => n + g.itens.length, 0);
    if (!total) return provisorio ? undefined : this.fechar();
    let k = 0;
    const filhos = [];
    for (const g of grupos) {
      if (!g.itens.length) continue;
      filhos.push(h('li.n3a-pal-grupo', { role: 'presentation' }, g.rotulo));
      for (const it of g.itens) {
        const id = `${this.o.prefixoId}-${k}`;
        const li = h('li', { role: 'option', id, 'aria-selected': k === 0 ? 'true' : 'false', 'data-nome': it.nome, 'data-grupo': g.id },
          h('span.nome', it.rotulo), it.descricao ? h('span.apoio', txt(it.descricao).slice(0, 140)) : null);
        li.addEventListener('pointerdown', (e) => {
          e.preventDefault();
          this.escolher(li);
        });
        li._item = it;
        filhos.push(li);
        k++;
      }
    }
    limpar(this.menu, filhos);
    this.menu.hidden = false;
    this.texto.setAttribute('aria-expanded', 'true');
    this.texto.setAttribute('aria-activedescendant', `${this.o.prefixoId}-0`);
  }

  async gruposBarra(prefixo) {
    const p = prefixo.toLowerCase();
    const casa = (n) => typeof n === 'string' && n.toLowerCase().startsWith(p);
    const cmdsBase = (this.o.comandos() || []).filter((c) => c && casa(c.nome))
      .map((c) => ({ nome: c.nome, rotulo: `/${c.nome}`, descricao: c.descricao, inserir: `/${c.nome} ` }));
    const cmds = [...cmdsBase];
    if (casa('segredo') && !cmds.some((c) => c.nome === 'segredo')) {
      cmds.push({
        nome: 'segredo',
        rotulo: '/segredo',
        descricao: 'Guardar ou citar segredo do cofre sem expor no chat',
        acaoSegredo: true,
      });
    }
    if (this.skills === null) this.skills = await listaOpcional('/api/v1/habilidades?ligadas=1', 'habilidades');
    if (this.prompts === null) {
      const qArea = estado.areaAtiva ? `&area=${enc(estado.areaAtiva)}` : '';
      this.prompts = await listaOpcional(`/api/v1/prompts?incluir_ideias=1${qArea}`, 'prompts');
    }
    const skills = this.skills.filter((s) => s && casa(s.nome || s.id))
      .map((s) => ({ nome: s.nome || s.id, rotulo: `/${s.nome || s.id}`, descricao: s.descricao, inserir: `/${s.nome || s.id} ` }));
    const prompts = this.prompts.filter((x) => x && (casa(x.slug_paleta || x.nome || x.id) || casa(x.nome || x.id)))
      .map((x) => ({
        nome: x.slug_paleta || x.nome || x.id,
        rotulo: txt(x.titulo, x.nome || x.slug_paleta),
        descricao: x.descricao,
        prompt: x,
      }));
    return [
      { id: 'comandos', rotulo: 'Comandos', itens: cmds.slice(0, MAX_ITENS_PALETA) },
      { id: 'skills', rotulo: 'Skills ativas', itens: skills.slice(0, MAX_ITENS_PALETA) },
      { id: 'prompts', rotulo: 'Prompts prontos', itens: prompts.slice(0, MAX_ITENS_PALETA) },
    ];
  }

  /**
   * `vivo()` diz se este pedido da paleta ainda é o da vez (a busca de arquivos não sai à toa);
   * `parcial(grupos)`, se dado, recebe antes os colegas quando os arquivos ainda não estão à mão.
   */
  async gruposArroba(prefixo, vivo = () => true, parcial = null) {
    const p = prefixo.toLowerCase();
    const areaAtual = estado.areaAtiva || '';
    if (this.citaveis === null || this.citaveisArea !== areaAtual) {
      this.citaveis = { equipe: null, pubs: null, raiz: null, buscas: new Map() };
      this.citaveisArea = areaAtual;
    }
    const c = this.citaveis;
    if (!c.equipe) c.equipe = equipeCitavel();
    if (!c.pubs) c.pubs = listaOpcional('/api/v1/publicados', 'publicados');
    const busca = this.arquivosCitaveis(c, areaAtual, prefixo, vivo);
    const [equipe, pubsLista] = await Promise.all([c.equipe, c.pubs]);
    // contrato (ROTAS §11): { agentes: [{ id, nome }] }; fallback em /api/orq/equipe; o id é o que se cita
    const ags = equipe.map((a) => a && { id: txt(a.id || a.slug).replace(/^@/, ''), nome: txt(a.nome) })
      .filter((a) => a && a.id && (a.id.toLowerCase().startsWith(p) || a.nome.toLowerCase().startsWith(p)))
      .map((a) => ({ nome: a.id, rotulo: `@${a.id}`, descricao: a.nome !== a.id ? a.nome : '', inserir: `@${a.id} ` }));
    const pubs = (pubsLista || [])
      .filter((x) => x && typeof x.slug === 'string' && x.slug && (
        !p
        || x.slug.toLowerCase().includes(p)
        || txt(x.titulo).toLowerCase().includes(p)
        || txt(x.dominio_proprio).toLowerCase().includes(p)
        || txt(x.origem_rel).toLowerCase().includes(p)
      ))
      .map((x) => {
        const slug = txt(x.slug).trim();
        const tit = txt(x.titulo, slug).trim();
        const dom = txt(x.dominio_proprio).trim();
        const pasta = x.origem_rel ? `${txt(x.area_id) ? `${txt(x.area_id)}/` : ''}${txt(x.origem_rel)}` : '';
        const partes = [`Página publicada: "${tit}"`, `slug=${slug}`];
        if (pasta) partes.push(`pasta=@${pasta}`);
        if (dom) partes.push(`dominio=${dom}`);
        partes.push(`link=/publicados/${enc(slug)}/abrir`);
        return {
          nome: `pub:${slug}`,
          rotulo: tit !== slug ? `${tit} (${slug})` : slug,
          descricao: dom || pasta || `/publicados/${enc(slug)}/abrir`,
          inserir: `[${partes.join(' · ')}] `,
        };
      });
    const montar = (achados) => [
      { id: 'publicados', rotulo: 'Páginas publicadas', itens: pubs.slice(0, MAX_ITENS_PALETA) },
      {
        id: 'arquivos',
        rotulo: 'Arquivos da pasta',
        itens: achados.slice(0, MAX_ITENS_PALETA).map((a) => {
          const cam = a.tipo === 'pasta' ? `${a.caminho}/` : a.caminho;
          return { nome: a.caminho, rotulo: `@${cam}`, inserir: `@${cam} ` };
        }),
      },
      { id: 'colegas', rotulo: 'Agentes e colegas', itens: ags.slice(0, MAX_ITENS_PALETA) },
    ];
    if (parcial && this.citaveis === c) {
      // arquivo em cache responde antes do relógio; senão os colegas vão já e os arquivos chegam depois
      const pronto = await Promise.race([busca, new Promise((ok) => setTimeout(ok, 0, null))]);
      if (pronto === null) parcial(montar([]));
    }
    const achados = await busca;
    if (this.citaveis !== c) return []; // trocou de área ou saiu no meio: nada da área anterior aparece
    return montar(achados);
  }

  /**
   * Arquivos do "@" pelas rotas da árvore da área (#105534: a tela pedia uma rota `arquivos/citaveis`
   * que o servidor nunca teve, e o 404 virava auto-correção). Prefixo curto: itens da raiz
   * (`arquivos/arvore`, uma vez por área). 2+ letras: `arquivos/buscar` na área inteira, depois da espera
   * entre teclas; resultado completo de um termo contido no prefixo responde sem pedido novo.
   */
  async arquivosCitaveis(c, area, prefixo, vivo) {
    if (!podeCitarArquivos(area)) return [];
    const p = termoCitavel(prefixo);
    if (p.length < MIN_BUSCA_ARQUIVOS) {
      if (!c.raiz) {
        c.raiz = api.arquivosArvore(area, '', { profundidade: 1, limite: LIMITE_ARQUIVOS })
          .then(({ dados }) => (Array.isArray(dados.itens) ? dados.itens : []), () => {
            c.raiz = null; // 429/403/queda: tenta de novo na próxima tecla
            return [];
          });
      }
      return filtrarCitaveis(await c.raiz, p);
    }
    for (const [termo, r] of c.buscas) {
      if (!r.truncado && p.includes(termo)) return filtrarCitaveis(r.itens, p);
    }
    await new Promise((ok) => setTimeout(ok, DEBOUNCE_ARQUIVOS_MS));
    if (!vivo() || this.citaveis !== c) return [];
    if (this.ctlArq) this.ctlArq.abort();
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctlArq = ctl;
    try {
      const { dados } = await api.arquivosBuscar(area, p, LIMITE_ARQUIVOS, ctl ? ctl.signal : undefined);
      const r = { itens: Array.isArray(dados.itens) ? dados.itens : [], truncado: dados.truncado === true };
      if (c.buscas.size >= TETO_BUSCAS_GUARDADAS) c.buscas.delete(c.buscas.keys().next().value);
      c.buscas.set(p, r);
      return filtrarCitaveis(r.itens, p);
    } catch {
      return []; // 429 (teto de buscas), 403 (conta sem arquivos) ou cancelada: o grupo some
    } finally {
      if (this.ctlArq === ctl) this.ctlArq = null;
    }
  }

  /** Teclado (devolve true se consumiu a tecla). */
  tecla(e) {
    if (!this.aberta()) return false;
    const ops = [...this.menu.querySelectorAll('[role="option"]')];
    let i = ops.findIndex((o) => o.getAttribute('aria-selected') === 'true');
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (ops.length) {
        i = e.key === 'ArrowDown' ? (i + 1) % ops.length : (i - 1 + ops.length) % ops.length;
        ops.forEach((o, k) => o.setAttribute('aria-selected', k === i ? 'true' : 'false'));
        this.texto.setAttribute('aria-activedescendant', ops[i].id);
        if (typeof ops[i].scrollIntoView === 'function') ops[i].scrollIntoView({ block: 'nearest' });
      }
      return true;
    }
    if ((e.key === 'Enter' || e.key === 'Tab') && ops.length && !e.isComposing) {
      e.preventDefault();
      this.escolher(ops[Math.max(0, i)]);
      return true;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      this.fechar();
      return true;
    }
    return false;
  }

  escolher(li) {
    const t = this.token || this.tokenAtual();
    const it = li && li._item;
    if (!t || !it) return this.fechar();
    if (it.acaoSegredo) {
      inserirNoCursor(this.texto, '', t.ini, t.fim);
      this.fechar();
      return dialogoSegredo({ campo: this.texto });
    }
    if (it.prompt) {
      this.fechar();
      return preencherPrompt(this.texto, t, it.prompt);
    }
    inserirNoCursor(this.texto, it.inserir, t.ini, t.fim);
    this.fechar();
    this.texto.focus();
  }
}

async function listaOpcional(url, campo) {
  try {
    const { dados } = await chamar(url);
    return Array.isArray(dados[campo]) ? dados[campo] : [];
  } catch {
    // sem permissão ou fora do ar: o grupo some. 404 de rota inexistente ainda vira auto-correção
    // (auto-erro.js): só chame rota declarada no servidor (contrato em paleta-arroba-arquivos.test.mjs).
    return [];
  }
}

/** Colegas do "@": `/api/v1/equipe/agentes`; vazio, cai nos funcionários ativos de `/api/orq/equipe`. */
async function equipeCitavel() {
  const equipe = await listaOpcional('/api/v1/equipe/agentes', 'agentes');
  if (equipe.length) return equipe;
  const funcs = await listaOpcional('/api/orq/equipe', 'funcionarios');
  return funcs
    .filter((f) => f && f.ativo !== false && (f.slug || f.identificador))
    .map((f) => ({ id: txt(f.slug || f.identificador).replace(/^@/, ''), nome: txt(f.nome || f.cargo) }));
}

/** Arquivos só com pessoa logada, Arquivos da VPS ligado e a área ativa conhecida e não arquivada (W-95, PS-A4). */
function podeCitarArquivos(area) {
  if (!area || !logado() || ehSoApps()) return false;
  const cap = estado.eu && estado.eu.capacidades;
  if (cap && cap.arquivos_vps === false) return false;
  const areas = Array.isArray(estado.areas) ? estado.areas : [];
  if (!areas.length) return true; // lista ainda não chegou: a área ativa padrão vale
  const a = areas.find((x) => x && x.id === area);
  return !!a && !a.arquivada;
}

/** Mesma comparação do servidor em arquivos/buscar (NFC + minúsculas). */
const termoCitavel = (s) => String(s || '').normalize('NFC').toLowerCase();

/** Itens com `p` no caminho, sem trancados (PS-A6): nome começando por `p` primeiro, depois os mais rasos. */
function filtrarCitaveis(itens, p) {
  const nome = (cam) => termoCitavel(cam.slice(cam.lastIndexOf('/') + 1));
  return (Array.isArray(itens) ? itens : [])
    .filter((a) => a && typeof a.caminho === 'string' && a.caminho && !a.trancado && termoCitavel(a.caminho).includes(p))
    .map((a) => ({ a, peso: nome(a.caminho).startsWith(p) ? 0 : 1, fundo: a.caminho.split('/').length }))
    .sort((x, y) => x.peso - y.peso || x.fundo - y.fundo || (x.a.caminho < y.a.caminho ? -1 : x.a.caminho > y.a.caminho ? 1 : 0))
    .map((x) => x.a);
}

/** Troca [ini, fim) por `texto` e põe o cursor no fim do trecho (nunca envia). */
export function inserirNoCursor(ta, texto, ini, fim) {
  const v = ta.value;
  const a = Number.isInteger(ini) ? ini : (typeof ta.selectionStart === 'number' ? ta.selectionStart : v.length);
  const b = Number.isInteger(fim) ? fim : (typeof ta.selectionEnd === 'number' ? ta.selectionEnd : a);
  ta.value = v.slice(0, a) + texto + v.slice(b);
  const p = a + texto.length;
  if (typeof ta.setSelectionRange === 'function') ta.setSelectionRange(p, p);
  ta.dispatchEvent(new Event('input', { bubbles: true }));
}

const RE_VAR = /\{\{\s*([A-Za-z0-9_]{1,40})\s*\}\}/g;

/** EM-T8: prompt pronto com {{variaveis}}: pede os valores e insere no cursor. Jamais envia. */
function preencherPrompt(ta, t, prompt) {
  const corpo = txt(prompt.texto || prompt.conteudo || prompt.corpo_prompt);
  const vars = [...new Set([...corpo.matchAll(RE_VAR)].map((m) => m[1]))].slice(0, 20);
  const aplicar = (valores) => {
    const final = corpo.replace(RE_VAR, (_, n) => (Object.hasOwn(valores, n) ? valores[n] : `{{${n}}}`));
    inserirNoCursor(ta, final, t.ini, t.fim);
    ta.focus();
  };
  if (!vars.length) return aplicar({});
  const campos = vars.map((n) => [n, h('input.campo', { type: 'text', 'aria-label': n, maxlength: '2000' })]);
  const dlg = abrirDialogo({
    titulo: `Prompt: ${txt(prompt.titulo || prompt.nome, prompt.atalho || prompt.slug_paleta)}`,
    corpo: [h('p.apoio', 'Preencha as variáveis. O texto entra no rascunho para tu revisar; nada é enviado sozinho.'),
      ...campos.map(([n, c]) => h('label.n3a-campo', h('span.mono', n), c))],
    rodape: [botao('Cancelar', {}, () => dlg.close()), botao('Inserir no rascunho', { classe: 'primario', 'data-acao': 'prompt-inserir' }, () => {
      aplicar(Object.fromEntries(campos.map(([n, c]) => [n, c.value])));
      dlg.close();
    })],
  });
}

// ---------------------------------------------------------------------------
// Anexos (W-80 + EM-N3b): upload resumível /api/v1/uploads (destino "anexo").
// ---------------------------------------------------------------------------

/** Confere os limites antes de subir. Devolve mensagem de recusa ou ''. */
export function conferirAnexos(atuais, novos) {
  if (atuais + novos.length > MAX_ANEXOS) return `Dá para anexar até ${MAX_ANEXOS} arquivos por pedido.`;
  const grande = novos.find((f) => f.size > MAX_ANEXO_BYTES);
  if (grande) return `O arquivo ${txt(grande.name)} tem ${bytes(grande.size)}; o limite é 100 MiB por arquivo.`;
  return '';
}

export const TENTATIVAS_UPLOAD = 5;
const MSG_UPLOAD = {
  'upload.disco_cheio': 'O servidor está sem espaço em disco agora. Tente de novo mais tarde.',
  // : o volume dos uploads passou do teto de ocupação ([limites] uploads_ocupacao_max_pct)
  'armazenamento.espaco_insuficiente': 'O disco do servidor está cheio demais para receber anexos. Quem administra precisa liberar espaço ou subir o teto de ocupação dos uploads.',
  'upload.nao_encontrado': 'O envio foi encerrado no servidor (a área saiu ou o envio venceu). Anexe de novo.',
  'upload.tamanho_obrigatorio': 'O navegador mandou a fatia sem tamanho. Tente de novo.',
  'upload.tamanho_divergente': 'A fatia chegou com tamanho diferente do declarado. Tente de novo.',
  'upload.incompleto': 'O envio não terminou. Tente de novo.',
};
/** Mensagem para a tela de um erro de upload (código do servidor quando conhecido). */
export function mensagemUpload(e) {
  const m = e && Object.hasOwn(MSG_UPLOAD, e.codigo) ? MSG_UPLOAD[e.codigo] : mensagemAmigavel(e);
  return `${m}${e && e.codigo ? ` (${e.codigo})` : ''}`;
}

async function lerErro(resp) {
  try {
    const j = await resp.json();
    return j && j.erro && typeof j.erro === 'object' ? j.erro : null;
  } catch {
    return null;
  }
}

/**
 * Sobe um arquivo em fatias (M1-WIRE-2b). `aoProgresso(enviados, total)`. Devolve { id, midia_id, … }:
 * `id` é o anexo_id de "concluir"; `midia_id` (GET /api/v1/midias/{id}) pode vir null.
 * PATCH leva Content-Length (o fetch põe pelo Blob; sem ele, 411), até 8 MiB. Fatia repetida → 409 com
 * offset_atual: continua dali. Tamanho divergente → relê o offset e repete. 404 upload.nao_encontrado
 * (saiu da área), 507 upload.disco_cheio e o resto param com a mensagem. `sinal` cancela e apaga.
 */
export async function subirArquivo(arquivo, { sessao, aoProgresso, sinal } = {}) {
  const corpo = { destino: 'anexo', tamanho_bytes: arquivo.size, mime: arquivo.type || 'application/octet-stream', nome: arquivo.name };
  if (sessao) corpo.sessao = sessao;
  if (estado.areaAtiva) corpo.area_id = estado.areaAtiva;
  const { dados } = await chamar('/api/v1/uploads', { metodo: 'POST', corpo, chave: novaChave(), sinal });
  const id = dados.upload_id;
  if (typeof id !== 'string' || !id) throw new ErroApi(502, { codigo: 'upload.sem_id', mensagem: 'O servidor não devolveu o upload.' });
  const fatia = Math.min(FATIA_MAX, Number(dados.tamanho_fatia_max) > 0 ? Number(dados.tamanho_fatia_max) : FATIA_MAX);
  let offset = Number(dados.offset) || 0;
  let falhas = 0;
  const url = `/api/v1/uploads/${enc(id)}`;
  const tentarDeNovo = (erro) => {
    if (++falhas > TENTATIVAS_UPLOAD) throw erro;
  };
  try {
    while (offset < arquivo.size) {
      const pedaco = arquivo.slice(offset, Math.min(arquivo.size, offset + fatia));
      let resp;
      try {
        resp = await fetch(url, {
          method: 'PATCH',
          headers: cabecalhosAuth({ 'Content-Type': 'application/offset+octet-stream', 'Upload-Offset': String(offset), 'Tus-Resumable': '1.0.0', 'X-Nucleo-Acao': '1' }),
          body: pedaco,
          credentials: 'same-origin',
          cache: 'no-store',
          signal: sinal,
        });
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        // rede caiu: pergunta ao servidor onde parou (HEAD) e continua dali
        tentarDeNovo(new ErroApi(0, null, true));
        offset = await offsetAtual(url, sinal, offset);
        continue;
      }
      if (!resp.ok) {
        const erro = await lerErro(resp);
        const codigo = erro && erro.codigo;
        if (resp.status === 409 && codigo !== 'contrato.conflito_idempotencia') {
          // fatia repetida ou offset divergente: o servidor diz onde está (detalhes.offset_atual)
          const oa = Number(erro && erro.detalhes && erro.detalhes.offset_atual);
          const antes = offset;
          offset = Number.isInteger(oa) && oa >= 0 && oa <= arquivo.size ? oa : await offsetAtual(url, sinal, offset);
          if (offset === antes) tentarDeNovo(new ErroApi(409, erro));
          if (aoProgresso) aoProgresso(offset, arquivo.size);
          continue;
        }
        if (resp.status === 400 && codigo === 'upload.tamanho_divergente') {
          tentarDeNovo(new ErroApi(400, erro));
          offset = await offsetAtual(url, sinal, offset);
          continue;
        }
        const e = new ErroApi(resp.status, erro);
        const ra = resp.headers.get('retry-after');
        if (ra && /^\d+$/.test(ra)) e.esperarS = Number(ra);
        throw e;
      }
      falhas = 0;
      const novo = Number(resp.headers.get('upload-offset'));
      offset = Number.isFinite(novo) && novo > offset ? novo : offset + pedaco.size;
      if (aoProgresso) aoProgresso(offset, arquivo.size);
    }
    const fim = await chamar(`${url}/concluir`, { metodo: 'POST', corpo: {}, chave: novaChave(), sinal });
    const d = fim.dados || {};
    const ref = d.anexo_id || (d.anexo && d.anexo.id) || d.upload_id || d.id;
    if (typeof ref !== 'string') throw new ErroApi(502, { codigo: 'upload.sem_anexo', mensagem: 'O servidor não devolveu o anexo.' });
    const midia = typeof d.midia_id === 'string' && /^[0-9a-f]{32}$/.test(d.midia_id) ? d.midia_id : null;
    return { id: ref, midia_id: midia, nome: txt(d.nome, arquivo.name), mime: txt(d.mime, arquivo.type), tamanho: arquivo.size };
  } catch (e) {
    if (e && e.name === 'AbortError') {
      fetch(url, { method: 'DELETE', headers: cabecalhosAuth({ 'X-Nucleo-Acao': '1' }), credentials: 'same-origin' }).catch(() => {});
    }
    throw e;
  }
}

async function offsetAtual(url, sinal, padrao) {
  await new Promise((r) => setTimeout(r, 800));
  const resp = await fetch(url, { method: 'HEAD', headers: cabecalhosAuth({ 'Tus-Resumable': '1.0.0' }), credentials: 'same-origin', cache: 'no-store', signal: sinal });
  if (!resp.ok) {
    // HEAD não tem corpo: o 404 de upload que sumiu vira o código do contrato
    throw new ErroApi(resp.status, resp.status === 404 ? { codigo: 'upload.nao_encontrado', mensagem: MSG_UPLOAD['upload.nao_encontrado'] } : null);
  }
  const n = Number(resp.headers.get('upload-offset'));
  return Number.isFinite(n) ? n : padrao;
}

// ---------------------------------------------------------------------------
// Mídias (M1-WIRE-2b, CM-34): GET /api/v1/midias/{id} da própria pessoa. Toda recusa é o mesmo
// 404 midia.nao_encontrada; 503 midia.ocupado traz Retry-After (espera até 5 s, 2 vezes).
// Inline só imagem/áudio/vídeo; svg nunca vira prévia (o servidor manda baixar).
// ---------------------------------------------------------------------------
export const RE_MIDIA = /^[0-9a-f]{32}$/;
export const midiaInline = (mime) => /^(image|audio|video)\//.test(String(mime || '')) && !/svg/i.test(String(mime || ''));

/** Blob da mídia, ou null se não existe / não é da pessoa (404). Outros erros sobem como ErroApi. */
export async function buscarMidia(id, { sinal, espera = (ms) => new Promise((r) => setTimeout(r, ms)), tentativas = 2 } = {}) {
  if (typeof id !== 'string' || !RE_MIDIA.test(id)) return null;
  for (let i = 0; ; i++) {
    let resp;
    try {
      resp = await fetch(`/api/v1/midias/${id}`, { headers: cabecalhosAuth(), credentials: 'same-origin', cache: 'no-cache', signal: sinal });
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      throw new ErroApi(0, null, true);
    }
    if (resp.ok) return resp.blob();
    if (resp.status === 404) return null;
    const erro = /json/.test(resp.headers.get('content-type') || '') ? await lerErro(resp) : null;
    const ra = Number(resp.headers.get('retry-after'));
    if (resp.status === 503 && i < tentativas) {
      await espera(Math.min(5, Number.isFinite(ra) && ra > 0 ? ra : 1) * 1000);
      continue;
    }
    const e = new ErroApi(resp.status, erro);
    if (Number.isFinite(ra) && ra > 0) e.esperarS = ra;
    throw e;
  }
}

/**
 * Gaveta de anexos de um compositor: chips com nome (M-73), <progress>, remover.
 * `lista` é o array de anexos do dono ({ nome, tamanho, id?, anexo?, estado }).
 */
export class Anexos {
  constructor(el, lista, { sessao, aoMudar } = {}) {
    this.el = el;
    this.lista = lista;
    this.sessao = sessao;
    this.aoMudar = aoMudar || (() => {});
  }

  async adicionar(arquivos, aoErro) {
    const recusa = conferirAnexos(this.lista.length, arquivos);
    if (recusa) return aoErro && aoErro(recusa);
    const novos = arquivos.map((f) => ({ nome: f.name, tamanho: f.size, estado: 'subindo', enviados: 0, ctrl: typeof AbortController === 'function' ? new AbortController() : null, arquivo: f }));
    this.lista.push(...novos);
    this.render();
    await Promise.all(novos.map(async (a) => {
      try {
        const r = await subirArquivo(a.arquivo, {
          sessao: this.sessao,
          sinal: a.ctrl ? a.ctrl.signal : undefined,
          aoProgresso: (n) => {
            a.enviados = n;
            if (a.prog) a.prog.value = n;
          },
        });
        a.id = r.id;
        a.midia_id = r.midia_id;
        a.mime = r.mime;
        a.estado = 'pronto';
        a.arquivo = null;
      } catch (e) {
        if (e && e.name === 'AbortError') return;
        a.estado = 'falhou';
        a.erro = mensagemUpload(e);
      }
      this.render();
    }));
  }

  remover(a) {
    if (a.ctrl && a.estado === 'subindo') a.ctrl.abort();
    if (a.previa && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(a.previa);
    const i = this.lista.indexOf(a);
    if (i >= 0) this.lista.splice(i, 1);
    this.render();
  }

  /** Miniatura de imagem pela mídia (GET /api/v1/midias/{id}), uma vez por anexo; 404 fica sem prévia. */
  previa(a) {
    if (a.previa !== undefined || a.estado !== 'pronto' || !a.midia_id || !/^image\//.test(a.mime || '') || !midiaInline(a.mime)) return;
    if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') return;
    a.previa = null;
    buscarMidia(a.midia_id).then((b) => {
      if (!b || !this.lista.includes(a)) return;
      a.previa = URL.createObjectURL(b);
      (this.comPrevia ||= new Set()).add(a);
      this.render();
    }).catch(() => {});
  }

  /** Abre o anexo já enviado no visualizador (miniatura, player por faixa, texto aos pedaços). */
  async ver(a) {
    const { abrirVisualizador, tipoDeMidia } = await import('./visualizador.js');
    const prontos = this.lista.filter((x) => x.estado === 'pronto' && RE_MIDIA.test(String(x.midia_id || '')) && tipoDeMidia(x.nome, x.mime));
    if (!prontos.includes(a)) return;
    abrirVisualizador(prontos.map((x) => {
      const tipo = tipoDeMidia(x.nome, x.mime);
      const base = `/api/v1/midias/${x.midia_id}`;
      return {
        nome: txt(x.nome),
        tipo,
        mime: txt(x.mime),
        tamanho: x.tamanho || 0,
        url: base,
        urlMini: tipo === 'imagem' ? `${base}/miniatura?lado=1024` : null,
        lerTexto: tipo === 'markdown' || tipo === 'texto'
          ? (inicio, etag) => chamar(`${base}/texto?inicio=${enc(inicio)}${etag ? `&etag=${enc(etag)}` : ''}`).then((r) => r.dados)
          : null,
      };
    }), prontos.indexOf(a));
  }

  pendentes() {
    return this.lista.filter((a) => a.estado === 'subindo').length;
  }

  ids() {
    return this.lista.filter((a) => a.estado === 'pronto' && typeof a.id === 'string').map((a) => a.id);
  }

  /** W-95: cancela envios em curso, revoga prévias (blob:) e limpa toda a lista. */
  limparTudo() {
    for (const a of [...this.lista]) {
      if (a && a.ctrl) {
        try { a.ctrl.abort(); } catch { /* noop */ }
      }
      if (a && a.previa && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(a.previa);
        a.previa = undefined;
      }
    }
    this.lista.length = 0;
    this.render();
  }

  /** Revoga a prévia (blob:) de anexo que saiu da lista por qualquer caminho (enviado, removido, limpo). */
  podar() {
    if (!this.comPrevia) return;
    for (const a of [...this.comPrevia]) {
      if (this.lista.includes(a)) continue;
      if (a.previa && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(a.previa);
      a.previa = undefined;
      this.comPrevia.delete(a);
    }
  }

  render() {
    this.podar();
    this.el.hidden = !this.lista.length;
    limpar(this.el, this.lista.map((a) => {
      const nome = h('span.n3a-anexo-nome');
      const ocultos = revelarEm(nome, txt(a.nome));
      this.previa(a);
      a.prog = a.estado === 'subindo' ? h('progress.n3a-anexo-prog', { max: String(a.tamanho || 1), value: String(a.enviados || 0), 'aria-label': `Enviando ${txt(a.nome)}` }) : null;
      return h(`span.anexo-chip.n3a-anexo.${a.estado || 'pronto'}`, { 'data-estado': a.estado || 'pronto', title: a.erro || undefined },
        a.previa ? h('img.n3a-anexo-mini', { src: a.previa, alt: '', 'data-midia': a.midia_id }) : null,
        nome,
        ocultos ? h('span.selo.vez', { title: 'Nome com caracteres ocultos' }, `${ocultos} oculto${ocultos > 1 ? 's' : ''}`) : null,
        h('span.apoio.mono', bytes(a.tamanho || 0)),
        a.prog,
        a.estado === 'falhou' ? h('span.selo.erro', 'falhou') : null,
        a.estado === 'pronto' && RE_MIDIA.test(String(a.midia_id || '')) ? botao('Ver', { classe: 'fantasma pequeno', rotuloAria: `Ver anexo ${txt(a.nome)}`, 'data-acao': 'anexo-ver' }, () => this.ver(a)) : null,
        botao('', { classe: 'fantasma icone pequeno', icone: 'fechar', rotuloAria: `Remover anexo ${txt(a.nome)}` }, () => this.remover(a)),
      );
    }));
    this.aoMudar();
  }
}

/** Arrastar-e-soltar e colar imagem no campo de texto. */
export function ligarSoltar(alvo, campo, aoArquivos) {
  alvo.addEventListener('dragover', (e) => {
    if (e.dataTransfer && [...(e.dataTransfer.types || [])].includes('Files')) {
      e.preventDefault();
      alvo.setAttribute('data-soltando', '1');
    }
  });
  alvo.addEventListener('dragleave', () => alvo.removeAttribute('data-soltando'));
  alvo.addEventListener('drop', (e) => {
    alvo.removeAttribute('data-soltando');
    const fs = e.dataTransfer ? [...(e.dataTransfer.files || [])] : [];
    if (fs.length) {
      e.preventDefault();
      aoArquivos(fs);
    }
  });
  campo.addEventListener('paste', (e) => {
    const fs = e.clipboardData ? [...(e.clipboardData.files || [])] : [];
    if (fs.length) {
      e.preventDefault();
      aoArquivos(fs);
    }
  });
}

// ---------------------------------------------------------------------------
// Agendamento inline (W-80): POST /api/v1/agenda/agendados, de_agente: false.
// Contrato Rust (EntradaCriarAgendado): `quando` é epoch ms (i64), `repetir` em minutos, `dias` ("12345").
// ---------------------------------------------------------------------------

export const LIMITE_TEXTO_AGENDADO = 8000;

export const OPCOES_REPETIR = [
  [0, 'Não repete'],
  [60, 'Toda hora'],
  [1440, 'Todo dia'],
  [10080, 'Toda semana'],
];

const DIAS_SEMANA = [
  ['D', 'Domingo'],
  ['S', 'Segunda-feira'],
  ['T', 'Terça-feira'],
  ['Q', 'Quarta-feira'],
  ['Q', 'Quinta-feira'],
  ['S', 'Sexta-feira'],
  ['S', 'Sábado'],
];

export function rotuloRepetir(min) {
  const n = Number(min) || 0;
  const ach = OPCOES_REPETIR.find(([v]) => v === n);
  if (ach) return ach[1].toLowerCase();
  if (n % 1440 === 0) return `a cada ${n / 1440} dias`;
  if (n % 60 === 0) return `a cada ${n / 60} h`;
  return `a cada ${n} min`;
}

let fusoEmpresaCache = '';
let fusoEmpresaTentado = false;

ouvir('estado-limpo', () => {
  fusoEmpresaCache = '';
  fusoEmpresaTentado = false;
});

export function fusoPadrao() {
  const deOrq = estado.orqEstado && typeof estado.orqEstado.fuso === 'string' ? estado.orqEstado.fuso.trim() : '';
  if (deOrq) return deOrq;
  if (fusoEmpresaCache) return fusoEmpresaCache;
  const deEmp = estado.empresa && typeof estado.empresa.fuso === 'string' ? estado.empresa.fuso.trim() : '';
  if (deEmp) return deEmp;
  return (typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : '')
    || 'America/Sao_Paulo';
}

/** Busca o fuso da empresa em /api/v1/config/empresa quando /api/orq/estado não traz `fuso` (cacheado até estado-limpo). */
export async function garantirFusoEmpresa(sinal) {
  const deOrq = estado.orqEstado && typeof estado.orqEstado.fuso === 'string' ? estado.orqEstado.fuso.trim() : '';
  if (deOrq) return deOrq;
  if (fusoEmpresaCache || fusoEmpresaTentado || !logado()) return fusoPadrao();
  const ger = estado.geracaoArea;
  fusoEmpresaTentado = true;
  try {
    const { dados } = await chamar('/api/v1/config/empresa', { sinal });
    if (!aindaValido(ger)) return fusoPadrao();
    if (dados && typeof dados.fuso === 'string' && dados.fuso.trim()) {
      fusoEmpresaCache = dados.fuso.trim();
      return fusoEmpresaCache;
    }
  } catch { /* fallback do aparelho (ex.: servidor sem /config/empresa) */ }
  return fusoPadrao();
}

/** Avança 1 dia civil no fuso dado (YYYY-MM-DD), imune a virada de horário de verão (DST). */
export function proximoDiaCivil(agoraMs, fuso) {
  const hoje = paraCampoLocal(agoraMs, fuso).slice(0, 10);
  const [a, m, d] = hoje.split('-').map(Number);
  const seg = new Date(Date.UTC(a, m - 1, d + 1));
  const pad = (n) => String(n).padStart(2, '0');
  return `${seg.getUTCFullYear()}-${pad(seg.getUTCMonth() + 1)}-${pad(seg.getUTCDate())}`;
}

/** Epoch ms → "AAAA-MM-DDTHH:MM" no fuso indicado (ou local do navegador). */
export function paraCampoLocal(ms, fuso) {
  const d = new Date(ms);
  const pad = (n) => String(n).padStart(2, '0');
  if (fuso && typeof Intl !== 'undefined') {
    try {
      const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', {
        timeZone: fuso, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
      }).formatToParts(d).map((x) => [x.type, x.value]));
      if (p.year && p.month && p.day && p.hour && p.minute) {
        return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
      }
    } catch { /* cai no horário local */ }
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatarHoraAgendada(ms, agora = Date.now(), fuso = fusoPadrao()) {
  const locAlvo = paraCampoLocal(ms, fuso);
  const locHoje = paraCampoLocal(agora, fuso);
  const hm = locAlvo.slice(11, 16);
  const diaMs = (s) => Date.UTC(+s.slice(0, 4), +s.slice(5, 7) - 1, +s.slice(8, 10));
  const dif = Math.round((diaMs(locAlvo) - diaMs(locHoje)) / 864e5);
  if (dif === 0) return `hoje ${hm}`;
  if (dif === 1) return `amanhã ${hm}`;
  if (dif === -1) return `ontem ${hm}`;
  const sem = new Date(ms).toLocaleDateString('pt-BR', { weekday: 'short', timeZone: fuso || undefined }).replace('.', '');
  return `${sem} ${locAlvo.slice(8, 10)}/${locAlvo.slice(5, 7)} ${hm}`;
}

/** "AAAA-MM-DDTHH:MM" do <input type=datetime-local> no fuso da empresa → ISO UTC. */
export function paraIsoNoFuso(local, fuso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(String(local || ''));
  if (!m) return null;
  const [a, me, d, ho, mi] = m.slice(1).map(Number);
  const utc = Date.UTC(a, me - 1, d, ho, mi);
  if (!fuso) return new Date(a, me - 1, d, ho, mi).toISOString();
  try {
    // diferença entre o relógio do fuso e o UTC naquele instante (duas passadas p/ horário de verão)
    let t = utc;
    for (let k = 0; k < 2; k++) {
      const partes = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: fuso, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
        .formatToParts(new Date(t)).map((p) => [p.type, p.value]));
      const visto = Date.UTC(+partes.year, +partes.month - 1, +partes.day, +partes.hour, +partes.minute);
      t = utc - (visto - t);
    }
    return new Date(t).toISOString();
  } catch {
    return null;
  }
}

/**
 * Controles reutilizáveis de agendamento (data/hora, atalhos rápidos, repetir e dias da semana).
 * Usado pela barra inline da Caixa e pelo diálogo de Agendar da Conversa.
 */
export function criarControlesQuando({ fuso = fusoPadrao, valor = '', repetir = 0, dias = '', aoMudar } = {}) {
  const fusoAtual = () => (typeof fuso === 'function' ? fuso() : fuso) || fusoPadrao();
  const campo = h('input.campo.n3a-quando-dt', {
    type: 'datetime-local',
    name: 'quando',
    'aria-label': 'Data e hora de mandar',
    value: valor,
    min: paraCampoLocal(Date.now(), fusoAtual()),
  });
  const selRep = h('select.campo.n3a-quando-rep', { name: 'repetir', 'aria-label': 'Repetir' },
    OPCOES_REPETIR.map(([v, rot]) => h('option', { value: String(v) }, rot)));
  selRep.value = String(Number(repetir) || 0);

  const marcados = new Set(dias ? [...String(dias)].map(Number).filter((x) => x >= 0 && x <= 6) : [0, 1, 2, 3, 4, 5, 6]);
  if (!marcados.size) for (let i = 0; i < 7; i++) marcados.add(i);
  const botoesDias = DIAS_SEMANA.map(([letra, nome], i) => {
    const b = h('button.botao.pequeno.n3a-dia', {
      type: 'button',
      title: nome,
      'aria-label': nome,
      'aria-pressed': marcados.has(i) ? 'true' : 'false',
      'data-dia': String(i),
    }, letra);
    b.addEventListener('click', () => {
      if (marcados.has(i)) marcados.delete(i);
      else marcados.add(i);
      if (!marcados.size) marcados.add(i);
      b.setAttribute('aria-pressed', marcados.has(i) ? 'true' : 'false');
      notificar();
    });
    return b;
  });
  const grupoDias = h('span.n3a-dias', { role: 'group', 'aria-label': 'Dias da semana em que sai', hidden: Number(selRep.value) === 0 }, botoesDias);

  const diasValor = () => (marcados.size === 7 || !marcados.size ? '' : [...marcados].sort((a, b) => a - b).join(''));
  const notificar = () => {
    grupoDias.hidden = Number(selRep.value) === 0;
    if (aoMudar) aoMudar();
  };

  campo.addEventListener('input', notificar);
  campo.addEventListener('change', notificar);
  selRep.addEventListener('change', notificar);

  const pular = (rotulo, calc) => botao(rotulo, { classe: 'fantasma pequeno n3a-atalho', 'data-atalho': rotulo }, () => {
    const f = fusoAtual();
    campo.min = paraCampoLocal(Date.now(), f);
    const res = calc(f);
    campo.value = typeof res === 'string' ? res : paraCampoLocal(res, f);
    notificar();
  });
  const atalhos = h('span.n3a-atalhos', { role: 'group', 'aria-label': 'Atalhos de horário' },
    pular('1 h', () => Date.now() + 3600e3),
    pular('amanhã 9h', (f) => `${proximoDiaCivil(Date.now(), f)}T09:00`),
    pular('48 h', () => Date.now() + 48 * 3600e3),
    pular('1 semana', () => Date.now() + 7 * 864e5),
  );

  const el = h('div.n3a-quando-linha', campo, atalhos, selRep, grupoDias);

  function ler() {
    const f = fusoAtual();
    const iso = paraIsoNoFuso(campo.value, f);
    if (!iso) return null;
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return null;
    const rep = Number(selRep.value) || 0;
    const dStr = rep > 0 ? diasValor() : '';
    return { quandoMs: ms, iso, fuso: f, repetir: rep, dias: dStr };
  }

  function limparValores() {
    campo.value = '';
    selRep.value = '0';
    marcados.clear();
    for (let i = 0; i < 7; i++) marcados.add(i);
    botoesDias.forEach((b) => b.setAttribute('aria-pressed', 'true'));
    grupoDias.hidden = true;
  }

  return { el, campo, selRep, grupoDias, ler, limpar: limparValores, focar: () => campo.focus() };
}

/**
 * Diálogo "Agendar": data/hora no fuso da empresa, atalhos, repetição, dias da semana e o texto atual.
 * `contexto`: { texto, sessao?, no?, agente?, pasta?, perfil?, conta_id?, funcionario_id?, modelo_tarefa?, esforco_tarefa? }.
 * Resolve com o agendado criado ou null.
 */
export function dialogoAgendar(contexto) {
  garantirCss();
  const rotQuando = h('span', `Quando (fuso ${fusoPadrao()})`);
  const daqui1h = paraCampoLocal(Date.now() + 3600e3, fusoPadrao());
  const ctrl = criarControlesQuando({ fuso: fusoPadrao, valor: daqui1h });
  garantirFusoEmpresa().then((f) => {
    if (f) rotQuando.textContent = `Quando (fuso ${f})`;
  });
  const texto = h('textarea.campo', { rows: '3', 'aria-label': 'Texto do pedido agendado', maxlength: String(LIMITE_TEXTO_AGENDADO) });
  texto.value = contexto.texto || '';
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  return new Promise((resolver) => {
    let criado = null;
    const bt = botao('Agendar', { classe: 'primario', 'data-acao': 'agendar-confirmar' }, async () => {
      erro.hidden = true;
      const q = ctrl.ler();
      if (!q || q.quandoMs <= Date.now()) {
        erro.hidden = false;
        erro.textContent = 'Escolha uma data e hora no futuro.';
        return;
      }
      if (!texto.value.trim()) {
        erro.hidden = false;
        erro.textContent = 'Escreva o pedido que vai sair na hora marcada.';
        return;
      }
      if ([...texto.value.trim()].length > LIMITE_TEXTO_AGENDADO) {
        erro.hidden = false;
        erro.textContent = 'O pedido agendado passa do limite de 8.000 caracteres.';
        return;
      }
      const textoFinal = await protegerSegredos(texto.value);
      if (textoFinal === null) return;
      const corpo = {
        quando: q.quandoMs,
        fuso: q.fuso,
        texto: textoFinal,
        repetir: q.repetir,
        ...(q.repetir > 0 && q.dias ? { dias: q.dias } : {}),
        de_agente: false,
      };
      for (const k of ['sessao', 'no', 'agente', 'pasta', 'perfil', 'conta_id', 'funcionario_id', 'modelo_tarefa', 'esforco_tarefa']) {
        if (contexto[k] !== undefined && contexto[k] !== null && contexto[k] !== '') corpo[k] = contexto[k];
      }
      if (estado.areaAtiva) corpo.area = estado.areaAtiva;
      bt.disabled = true;
      try {
        const { dados } = await chamar('/api/v1/agenda/agendados', { metodo: 'POST', corpo, chave: novaChave() });
        criado = dados.agendado || dados.resultado || dados;
        dlg.close();
        avisarComLink(criado, q);
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        bt.disabled = false;
      }
    });
    const dlg = abrirDialogo({
      titulo: 'Agendar pedido',
      classe: 'n3a-dlg-agendar',
      corpo: [
        h('div.n3a-campo', rotQuando, ctrl.el),
        h('label.n3a-campo', h('span', 'Pedido'), texto),
        erro,
      ],
      rodape: [botao('Cancelar', {}, () => dlg.close()), bt],
      aoFechar: () => resolver(criado),
    });
  });
}

export function avisarComLink(criado, q) {
  const fuso = (q && q.fuso) || fusoPadrao();
  const desc = q && q.quandoMs
    ? `Agendado para ${formatarHoraAgendada(q.quandoMs, Date.now(), fuso)}${q.repetir ? `, ${rotuloRepetir(q.repetir)}` : ''}. `
    : 'Pedido agendado. ';
  const caixa = typeof document !== 'undefined' && document.getElementById('avisos');
  if (!caixa) return avisar(desc.trim());
  const a = botao('Ver em Agenda › Agendados', { classe: 'fantasma pequeno', 'data-acao': 'ver-agendados' }, () => emitir('navegar', { vista: 'agenda', subvista: 'agendados' }));
  const item = h('div.aviso-flutua', { role: 'status', 'data-agendado': criado && criado.id ? String(criado.id) : '' }, desc, a);
  caixa.append(item);
  setTimeout(() => item.remove(), 8000);
}

export { contarOcultos };
