// Configurações, parte A (W-68, W-69.2, W-69.3 e a Conta ampliada de §5):
// Conta (sessões, 2FA com 8 códigos de reserva, senha), Pessoas e acessos, Avisos e aparelhos
// (pareamento QR em <canvas> + SAS digitado, EM-N4 W-68.2), Roteador e permissões, Ditado.
// A tela só chama a API: papel, 2FA e Nível 3 se conferem no servidor; aqui só se esconde o que não cabe.

import { h, botao, limpar, icone } from '../dom.js';
import { estado, souAdmin, ehSoApps, rotuloNo } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, lista, obj, enc, ler, mudar, textoErro, Recurso, interruptor, segmentos,
  tabela, seletor, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto, cabSecao, seloEstado, contagem, iniciais,
  botaoForaDeOnda, MOTIVO_AJUDANTE,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';

/** Barra fixa de salvar ("Alterações não salvas" + Descartar + Salvar), sempre mantendo o botão Salvar acessível. */
export function criarBarraSalvar({
  rotuloSalvar = 'Salvar',
  dataAcao = 'salvar',
  rotuloDescartar = 'Descartar',
  aoSalvar,
  aoDescartar,
  disabled = false,
} = {}) {
  let sujo = false;
  let tmSalvo = null;
  const msg = h('span.n4t-barra-salvar-msg', { role: 'status', 'aria-live': 'polite' }, 'Tudo salvo.');
  const btDescartar = botao(rotuloDescartar, {
    classe: 'fantasma pequeno',
    'data-acao': `${dataAcao}-descartar`,
    hidden: true,
  }, () => {
    marcarSujo(false);
    if (aoDescartar) aoDescartar();
  });
  const btSalvar = botao(rotuloSalvar, {
    classe: 'primario',
    'data-acao': dataAcao,
    disabled: disabled ? true : undefined,
  }, async () => {
    if (aoSalvar) await aoSalvar();
  });
  const el = h('div.n4t-barra-salvar', { 'data-barra-salvar': dataAcao, 'data-sujo': '0' },
    msg,
    h('div.acoes', btDescartar, btSalvar),
  );
  const marcarSujo = (valor = true) => {
    sujo = Boolean(valor);
    clearTimeout(tmSalvo);
    el.removeAttribute('data-salvo');
    el.setAttribute('data-sujo', sujo ? '1' : '0');
    msg.textContent = sujo ? 'Alterações não salvas' : 'Tudo salvo.';
    btDescartar.hidden = !sujo;
  };
  const marcarSalvo = (texto = 'Salvo ✓') => {
    sujo = false;
    el.setAttribute('data-sujo', '0');
    el.setAttribute('data-salvo', '1');
    msg.textContent = texto;
    btDescartar.hidden = true;
    clearTimeout(tmSalvo);
    tmSalvo = setTimeout(() => {
      el.removeAttribute('data-salvo');
      if (!sujo) msg.textContent = 'Tudo salvo.';
    }, 2000);
  };
  return { el, btSalvar, btDescartar, marcarSujo, marcarSalvo, ehSujo: () => sujo };
}

const iconeSeguro = (nome, reserva = 'audio') => (icone(nome).childNodes.length > 0 ? nome : reserva);

/**
 * Erros do pareamento (m1_aparelhos.rs + clientes-nativos/pareamento.rs, main a95fd11) em texto claro.
 * `fechar`: o pedido acabou (queimado, consumido, vencido) e só um código novo resolve.
 */
export function erroPareamento(e) {
  const cod = e && e.codigo;
  const det = (e && e.detalhes) || {};
  if (cod === 'pareamento_pendentes_demais') {
    const min = Math.max(1, Math.ceil(Number(det.retry_after_s || 0) / 60));
    const quem = det.teto === 'origem' ? 'desta rede' : 'teus';
    return { texto: `Há pedidos de pareamento ${quem} demais em aberto. Conclua um ou espere uns ${min} min até o mais antigo vencer.`, fechar: true };
  }
  if (cod === 'sas_divergente') return { texto: 'O número não confere com o do aparelho. Confira e digite de novo (na terceira vez o pedido é encerrado).', fechar: false };
  if (cod === 'pareamento_queimado' || cod === 'pareamento_ja_consumido' || cod === 'pareamento_fase_invalida' || (e && e.status === 410)) {
    return { texto: 'Este pedido de pareamento foi encerrado (tentativas erradas demais ou venceu). Feche e gere outro código.', fechar: true };
  }
  return { texto: typeof e === 'string' ? e : textoErro(e), fechar: false };
}

const C = '/api/v1/config';
export const souAdminPessoaCfg = () => !!estado.eu && souAdmin() && estado.eu.tipo_ator === 'pessoa';

/**
 * Nível 3 com a mesma repetição única das outras telas: desafio vencido ou desconhecido no servidor
 * (`auth.desafio_expirado`) pede um novo uma vez. Devolve null se a pessoa cancelar.
 */
export async function comNivel3Cfg(acao_codigo, alvo, fazer, obter = obterDesafio) {
  for (let tentativa = 0; ; tentativa++) {
    const d = await obter('admin_nivel3', { acao_codigo, alvo });
    if (!d) return null;
    try { return (await fazer(d)) || {}; } catch (e) {
      if (tentativa === 0 && e && e.codigo === 'auth.desafio_expirado') continue;
      throw e;
    }
  }
}

/**
 * Prévia de `GET /config/pessoas/{p}/impacto-desativacao` (c3_pessoas.rs, PES-07/EP10-10) em frases:
 * `linhas` do que para e `chaves` que a pessoa via (só nomes, nunca valores) para trocar depois.
 */
export function resumoImpacto(dados) {
  const i = obj(obj(dados).impacto);
  const n = (v) => Math.max(0, Number(v) || 0);
  const nomes = (v) => lista(v).map((x) => (typeof x === 'string' ? x : txt(obj(x).nome || obj(x).id || obj(x).conta_id))).filter(Boolean);
  const linhas = [`${n(i.sessoes_web_ativas)} sessão(ões) no navegador e ${n(i.aparelhos_ativos)} aparelho(s) saem na hora.`];
  if (nomes(i.areas).length) linhas.push(`Sai das áreas: ${nomes(i.areas).join(', ')}.`);
  if (nomes(i.apps).length) linhas.push(`Perde o acesso aos apps: ${nomes(i.apps).join(', ')}.`);
  if (n(i.agenda_itens_ligados)) linhas.push(`${n(i.agenda_itens_ligados)} item(ns) da agenda param.`);
  if (lista(i.contas_agente_pessoais).length) linhas.push(`${lista(i.contas_agente_pessoais).length} conta(s) de agente pessoal(is) ficam paradas.`);
  if (lista(i.contas_agente_time_em_nos_da_pessoa).length) linhas.push(`${lista(i.contas_agente_time_em_nos_da_pessoa).length} perfil(is) de conta do time nas máquinas dela são apagados.`);
  return { linhas, chaves: nomes(i.chaves_para_rotacionar) };
}

/**
 * "Projetos" da pessoa = áreas (decisão do Leo). As áreas vêm de `GET /api/v1/areas?incluir_arquivadas=1`
 * (o administrador vê todas, com `membros[{pessoa, papel_area}]`); arquivada fica de fora (409 no PUT).
 */
export const PAPEIS_AREA = [['operador', 'Operador'], ['somente_leitura', 'Somente leitura'], ['administrador', 'Administrador da área']];
const mesmaPessoa = (a, p) => String(a || '').trim().toLowerCase() === String(obj(p).pessoa || '').trim().toLowerCase()
  || (!!obj(p).email && String(a || '').trim().toLowerCase() === String(p.email).trim().toLowerCase());

/** Áreas ativas em que a pessoa é membro: `[{ id, nome, papel_area }]`. */
export function areasDaPessoa(areas, p) {
  return lista(areas).filter((a) => !a.arquivada).flatMap((a) => {
    const m = lista(a.membros).find((x) => mesmaPessoa(x.pessoa, p));
    return m ? [{ id: txt(a.id), nome: txt(a.nome, a.id), papel_area: txt(m.papel_area, 'operador') }] : [];
  });
}

/**
 * Plano de `PUT /api/v1/areas/{id}/membros` (c3_admin.rs `definir_membros`, que SUBSTITUI a lista): para cada área
 * ativa cuja escolha mudou, a lista inteira de `{pessoa, papel_area}` com a pessoa entrando, saindo ou trocando de
 * papel. `escolha`: Map id → papel_area ou null (fora). Área sem mudança não entra.
 */
export function planoProjetos(areas, p, escolha) {
  const plano = [];
  for (const a of lista(areas)) {
    if (a.arquivada || !escolha.has(txt(a.id))) continue;
    const quer = escolha.get(txt(a.id));
    const atuais = lista(a.membros).map((m) => ({ pessoa: txt(m.pessoa), papel_area: txt(m.papel_area, 'operador') }));
    const i = atuais.findIndex((m) => mesmaPessoa(m.pessoa, p));
    if (i < 0 && !quer) continue;
    if (i >= 0 && atuais[i].papel_area === quer) continue;
    let membros;
    if (!quer) membros = atuais.filter((_, k) => k !== i);
    else if (i >= 0) membros = atuais.map((m, k) => (k === i ? { pessoa: m.pessoa, papel_area: quer } : m));
    else membros = [...atuais, { pessoa: txt(p.pessoa), papel_area: quer }];
    plano.push({ area: txt(a.id), nome: txt(a.nome, a.id), membros });
  }
  return plano;
}

const assinaturaMembros = (a) => lista(obj(a).membros).map((m) => `${txt(m.pessoa).toLowerCase()}:${txt(m.papel_area, 'operador')}`).sort().join('|');

/** Tentativas por área quando o servidor recusa com 409 `area.conflito_versao` (cada uma relê e pergunta de novo). */
export const TENTATIVAS_CAS_AREA = 3;

/**
 * Grava os projetos sem perder escrita alheia. O `PUT /areas/{id}/membros` substitui a lista e tem CAS (A4):
 * `etag_base` obrigatório, igual ao `etag_membros` que `GET /api/v1/areas/{id}` dá ao administrador, e o alvo do
 * Nível 3 leva esse `etag_base`. Antes de cada passo, e antes de pedir o desafio, relê a área e recalcula o passo
 * sobre essa leitura; se ela mudou desde o que a pessoa viu, `avisarMudou(nome)` pergunta antes de gravar (false
 * para). No 409 `area.conflito_versao` (antes ou depois da prova) nada foi gravado: relê, pergunta de novo e refaz,
 * até `TENTATIVAS_CAS_AREA` vezes. `reler(id)` → área; `gravar(passo)` → resposta ou null (cancelou), com
 * `passo = { area, nome, membros, etag_base }`. Devolve os nomes gravados; erro leva `feitas`.
 */
export async function executarProjetos(abertas, p, escolha, { reler, gravar, avisarMudou }) {
  const feitas = [];
  try {
    for (const inicial of planoProjetos(abertas, p, escolha)) await passoProjetos(abertas, p, escolha, inicial, feitas, { reler, gravar, avisarMudou });
  } catch (e) {
    if (typeof e === 'string') throw Object.assign(new Error(e), { texto: e, feitas });
    if (e && typeof e === 'object' && !e.feitas) e.feitas = feitas;
    throw e;
  }
  return feitas;
}

const falhaProjetos = (feitas, texto) => Object.assign(new Error(texto), { feitas, texto });

async function passoProjetos(abertas, p, escolha, inicial, feitas, { reler, gravar, avisarMudou }) {
  let visto = lista(abertas).find((a) => txt(a.id) === inicial.area);
  for (let tentativa = 0; ; tentativa++) {
    const agora = { ...obj(await reler(inicial.area)), id: inicial.area };
    if (agora.arquivada) throw falhaProjetos(feitas, `${inicial.nome} foi arquivada; nada gravado nela.`);
    const passo = planoProjetos([agora], p, new Map([[inicial.area, escolha.get(inicial.area)]]))[0];
    if (!passo) { feitas.push(inicial.nome); return; } // outra tela já deixou como a pessoa quer
    const etag = txt(agora.etag_membros);
    if (!etag) throw falhaProjetos(feitas, `Sem a versão da lista de membros de ${inicial.nome}: recarregue a página.`);
    if (assinaturaMembros(visto) !== assinaturaMembros(agora) && !(await avisarMudou(inicial.nome))) {
      throw falhaProjetos(feitas, `A área ${inicial.nome} mudou: confira e salve de novo.`);
    }
    visto = agora;
    let r;
    try {
      r = await gravar({ area: passo.area, nome: inicial.nome, membros: passo.membros, etag_base: etag });
    } catch (e) {
      if (e && e.codigo === 'area.conflito_versao' && tentativa + 1 < TENTATIVAS_CAS_AREA) continue;
      if (e && e.codigo === 'area.conflito_versao') throw falhaProjetos(feitas, `A área ${inicial.nome} continua mudando enquanto você grava: confira e salve de novo.`);
      throw e;
    }
    if (!r) throw falhaProjetos(feitas, `Parou em ${inicial.nome}: confirmação cancelada.`);
    feitas.push(inicial.nome);
    return;
  }
}

/** Texto do resultado de `POST /suspender` (`{ pessoa, cascata }`, c3_pessoas.rs). */
export function textoSuspensao(nome, dados) {
  const c = obj(obj(dados).cascata);
  const pend = lista(c.pendencias).map(String);
  return `Acesso de ${nome} suspenso: ${Number(c.sessoes_web_derrubadas) || 0} sessão(ões) encerrada(s).${pend.length ? ` Ficou pendente: ${pend.join(', ')}.` : ''}`;
}

/** Desenha um QR que vem pronto do servidor (linhas de '0'/'1') num <canvas> 2D, sem style=. */
export function desenharQr(canvas, modulos) {
  const linhas = lista(modulos).map((l) => String(l)).filter((l) => /^[01]+$/.test(l));
  const n = linhas.length;
  if (!n || linhas.some((l) => l.length !== n) || n > 177) return false;
  const margem = 4;
  const lado = Math.max(4, Math.floor(232 / (n + margem * 2)));
  canvas.width = (n + margem * 2) * lado;
  canvas.height = canvas.width;
  const ctx = canvas.getContext && canvas.getContext('2d');
  if (!ctx) return false;
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000000';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (linhas[y][x] === '1') ctx.fillRect((x + margem) * lado, (y + margem) * lado, lado, lado);
  return true;
}

function blocoQr(modulos, rotulo) {
  const cv = h('canvas.n4t-qr', { role: 'img', 'aria-label': rotulo, width: '232', height: '232' });
  const ok = desenharQr(cv, modulos);
  return ok ? cv : h('p.alerta', 'O servidor não mandou um QR válido; use o código curto.');
}

export const NOME_CONTA_MAX = 120;
/** Nome aparado se cabe no `alterar_conta` (1..120, sem caractere de controle); senão null. */
export function nomeContaValido(v) {
  const n = txt(v).trim();
  return n && [...n].length <= NOME_CONTA_MAX && !/\p{Cc}/u.test(n) ? n : null;
}

export const APELIDO_PASSKEY_MAX = 60;
/** Apelido opcional de Passkey (`c3_conta.rs`: vazio vira "Passkey", ou 1..60 sem controle); inválido → null. */
export function apelidoPasskeyValido(v) {
  const n = txt(v).trim();
  if (!n) return '';
  return [...n].length <= APELIDO_PASSKEY_MAX && !/\p{Cc}/u.test(n) ? n : null;
}

function b64uParaBytes(s) {
  const t = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = t.length % 4 ? '='.repeat(4 - (t.length % 4)) : '';
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesParaB64u(buf) {
  const b = buf instanceof Uint8Array
    ? buf
    : ArrayBuffer.isView(buf)
      ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
      : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Converte `OpcoesRegistroPasskey` (`c3_conta.rs` / `passkey_webauthn.rs`, serde camelCase) em
 * `PublicKeyCredentialCreationOptions` para `navigator.credentials.create({ publicKey })`.
 */
export function opcoesCriacaoPasskey(o) {
  const pk = obj(o);
  const algs = lista(pk.pubKeyCredParams);
  const pubKeyCredParams = algs.length
    ? algs.map((a) => (typeof a === 'number' ? { type: 'public-key', alg: a } : a))
    : [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }];
  const rk = txt(pk.residentKey, 'required');
  return {
    challenge: b64uParaBytes(pk.challenge),
    rp: {
      id: pk.rpId || undefined,
      name: txt(pk.rpName || pk.rpId, 'CorpPane'),
    },
    user: {
      id: b64uParaBytes(pk.userId),
      name: txt(pk.userName),
      displayName: txt(pk.userDisplayName || pk.userName),
    },
    pubKeyCredParams,
    timeout: Number(pk.timeoutMs) || 120000,
    excludeCredentials: lista(pk.excludeCredentialIds).map((c) => ({ type: 'public-key', id: b64uParaBytes(c) })),
    authenticatorSelection: {
      userVerification: txt(pk.userVerification, 'required'),
      residentKey: rk,
      requireResidentKey: rk === 'required',
    },
    attestation: 'none',
  };
}

/** Serializa a credencial de `navigator.credentials.create` no formato `RespostaRegistroPasskey` (serde camelCase). */
export function serializarRegistroPasskey(cred) {
  if (!cred || !cred.response) throw 'A Passkey não devolveu o atestado do autenticador.';
  const r = cred.response;
  if (!r.clientDataJSON || !r.attestationObject) throw 'A resposta da Passkey veio incompleta.';
  return {
    credentialIdB64url: cred.rawId ? bytesParaB64u(cred.rawId) : txt(cred.id),
    clientDataJsonB64url: bytesParaB64u(r.clientDataJSON),
    attestationObjectB64url: bytesParaB64u(r.attestationObject),
  };
}

/** Mensagens claras para os erros do cadastro, listagem e remoção de Passkeys. */
export function erroPasskey(e, { acao = 'registrar', doisPassosAtivo = true, temPasskey = false } = {}) {
  if (typeof e === 'string') return e;
  if (e && (e.status === 501 || e.codigo === 'servidor.nao_ligado')) {
    return 'Passkeys não estão habilitadas neste servidor.';
  }
  if (e && e.name === 'NotAllowedError') {
    return acao === 'registrar' ? 'Cadastro da Passkey cancelado ou fora do prazo.' : 'Confirmação da Passkey cancelada ou fora do prazo.';
  }
  if (e && e.name === 'InvalidStateError') {
    return 'Este autenticador já possui uma Passkey cadastrada nesta conta.';
  }
  if (e && (e.name === 'NotSupportedError' || e.name === 'SecurityError')) {
    return 'Este navegador ou endereço não permite criar Passkeys (WebAuthn exige HTTPS compatível).';
  }
  const cod = txt(e && e.codigo);
  if (acao === 'remover' && e && e.status === 409 && (!cod || /ultimo_fator|fator_obrigatorio/.test(cod))) {
    return 'Não dá para remover esta Passkey porque ela é o último fator obrigatório da conta. Cadastre outra Passkey ou ative o 2FA antes.';
  }
  const faltaFatorPrevio = acao === 'registrar' && !doisPassosAtivo && !temPasskey && (
    cod === 'auth.dois_passos_inativo'
    || cod === 'auth.passkey_ausente'
    || cod === 'auth.reauth_titular_obrigatoria'
    || cod === 'auth.fator_obrigatorio'
    || (!cod && e && (e.status === 403 || e.status === 409))
  );
  if (faltaFatorPrevio) {
    return 'Para cadastrar a primeira Passkey, ative antes a verificação em dois passos (2FA) nesta página — a confirmação do titular exige um fator prévio.';
  }
  return textoErro(e);
}

// ---------------------------------------------------------------------------
// Conta ampliada
// ---------------------------------------------------------------------------
export class PainelContaExtra {
  constructor({ aoMudar, obter } = {}) {
    carregarCssN4();
    this.obter = obter || obterDesafio;
    this._removendoPasskey = null;
    this.rec = new Recurso(async (s) => {
      const [c, se, pk] = await Promise.all([
        ler(`${C}/conta`, s),
        ler(`${C}/conta/sessoes`, s).catch(() => ({ dados: { sessoes: [] } })),
        ler(`${C}/conta/passkeys`, s).catch((e) => ({ dados: { passkeys: [] }, erro: e })),
      ]);
      const passkeysLista = lista(obj(pk.dados).passkeys);
      const totalPasskeys = Number.isFinite(Number(c.dados.passkeys)) ? Number(c.dados.passkeys) : passkeysLista.length;
      return { ...c.dados, passkeys: totalPasskeys, sessoes: lista(se.dados.sessoes), passkeysLista, erroPasskeys: pk.erro || null };
    }, { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    return this.rec.render((d) => {
      const dp = obj(d.dois_passos);
      const pks = lista(d.passkeysLista);
      return [
        h('section.cartao.cfg-bloco', { 'aria-label': 'Perfil' },
          cabSecao('Perfil', 'Nome que o time vê nas conversas.', botao('Editar nome', { classe: 'pequeno', icone: 'editar', 'data-acao': 'editar-nome' }, () => this.editarNome(d))),
          h('dl.n4t-meta',
            h('div', h('dt', 'Nome'), h('dd', seguro(d.nome, '—'))),
            d.email_mascarado ? h('div', h('dt', 'E-mail'), h('dd.mono', seguro(d.email_mascarado))) : null,
            h('div', h('dt', 'Passkeys'), h('dd.num', { 'data-conta-passkeys-total': '' }, num(d.passkeys)))),
        ),
        this.blocoPasskeys(d, dp, pks),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Sessões ativas' },
          cabSecao('Sessões ativas', 'Cada navegador ou aparelho com a tua conta aberta.',
            d.sessoes.length > 1 ? botao('Encerrar as outras', { classe: 'perigo pequeno', 'data-acao': 'encerrar-outras' }, () => this.encerrar(null)) : null),
          tabela('Sessões', ['Aparelho', 'Onde', 'Último uso', ''], d.sessoes.map((s) => h('tr', { 'data-sessao-conta': txt(s.id) },
            h('td', seguro(s.aparelho, 'navegador'), s.atual ? h('span.selo.ok', ' esta') : null),
            h('td', seguro(s.local, '—')), h('td', quando(s.ultimo_uso)),
            h('td', s.atual ? null : botao('Encerrar', { classe: 'pequeno', 'data-acao': 'encerrar-sessao' }, () => this.encerrar(s))))))),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Verificação em dois passos' },
          h('h2', 'Verificação em dois passos'),
          h('p', dp.ativo ? [seloEstado('ativo'), ` Códigos de reserva restantes: ${num(dp.codigos_restantes)}.`] : [seloEstado('desligado'), ' Administrador precisa de 2FA para promover pessoas e mexer na instalação.']),
          h('div.acoes',
            !dp.ativo ? botao('Ativar 2FA', { classe: 'primario pequeno', 'data-acao': 'ativar-2fa' }, () => this.ativar2fa()) : null,
            dp.ativo ? botao('Gerar códigos novos', { classe: 'pequeno', 'data-acao': 'novos-codigos' }, () => this.novosCodigos()) : null),
        ),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Senha' },
          h('h2', 'Senha'),
          h('div.acoes', botao('Trocar senha', { classe: 'pequeno', icone: 'cadeado', 'data-acao': 'trocar-senha' }, () => this.trocarSenha()))),
      ];
    });
  }

  blocoPasskeys(d, dp, pks) {
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Passkeys', 'data-bloco': 'passkeys' },
      cabSecao('Passkeys', 'Chaves de acesso por biometria, PIN ou chave física para login e confirmações de Nível 3.',
        botao('Cadastrar Passkey', { classe: 'primario pequeno', icone: 'cadeado', 'data-acao': 'cadastrar-passkey' }, () => this.cadastrarPasskey(d))),
      !d.erroPasskeys && !dp.ativo && !pks.length && !(Number(d.passkeys) > 0)
        ? h('p.apoio', { 'data-aviso': 'passkey-requer-2fa' }, 'Sem outra Passkey cadastrada, ative antes a verificação em dois passos (2FA) abaixo para confirmar a tua identidade.')
        : null,
      d.erroPasskeys
        ? h('p.alerta', { role: 'alert' }, erroPasskey(d.erroPasskeys, { acao: 'listar' }))
        : pks.length
          ? tabela('Passkeys cadastradas', ['Apelido', 'Cadastrada em', 'Último uso', ''], pks.map((pk) => {
            const uso = pk.ultimo_uso_em ?? pk.ultimo_uso;
            return h('tr', { 'data-passkey': txt(pk.id) },
              h('td', seguro(pk.apelido, 'Passkey'), h('div.apoio.mono', seguro(pk.id))),
              h('td', quando(pk.criado_em)),
              h('td', uso ? quando(uso) : 'Ainda não usada'),
              h('td', botao('Remover', {
                classe: 'perigo pequeno',
                rotuloAria: `Remover Passkey ${txt(pk.apelido, 'Passkey')}`,
                'data-acao': 'remover-passkey',
                'data-passkey-id': txt(pk.id),
              }, () => this.removerPasskey(pk, d))));
          }))
          : h('div.n4t-vazio-cta',
            h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhuma Passkey cadastrada ainda.'),
            botao('Cadastrar primeira Passkey', { classe: 'pequeno', 'data-acao': 'cadastrar-passkey-vazio' }, () => this.cadastrarPasskey(d)),
          ),
    );
  }

  async comTitular(acao_codigo, alvo, fazer) {
    for (let tentativa = 0; ; tentativa++) {
      const desafio = await this.obter('titular_reauth', { acao_codigo, alvo });
      if (!desafio) return null;
      try {
        return (await fazer(desafio)) || {};
      } catch (e) {
        if (tentativa === 0 && e && e.codigo === 'auth.desafio_expirado') continue;
        throw e;
      }
    }
  }

  cadastrarPasskey(d) {
    if (!globalThis.navigator || !navigator.credentials || typeof navigator.credentials.create !== 'function') {
      avisar('Este navegador não oferece suporte a Passkeys (WebAuthn). Use um navegador compatível em HTTPS.', true);
      return;
    }
    const dp = obj(d && d.dois_passos);
    const temPasskey = lista(d && d.passkeysLista).length > 0 || Number(d && d.passkeys) > 0;
    const ctxErro = { acao: 'registrar', doisPassosAtivo: !!dp.ativo, temPasskey };
    const inp = h('input.campo', {
      type: 'text',
      maxlength: String(APELIDO_PASSKEY_MAX),
      autocomplete: 'off',
      placeholder: 'Ex.: MacBook Touch ID ou YubiKey',
      'aria-label': 'Apelido da Passkey',
    });
    dialogoForm({
      titulo: 'Cadastrar Passkey',
      rotuloOk: 'Continuar',
      corpo: [
        h('label.rotulo', 'Apelido (opcional)', inp),
        !dp.ativo && !temPasskey
          ? h('p.apoio', { 'data-aviso': 'passkey-requer-2fa' }, 'Sem outra Passkey, a confirmação do titular pede 2FA ativo (senha atual + código do autenticador). Se ainda não ativou, ative o 2FA nesta página primeiro.')
          : null,
        h('p.apoio', 'Depois de confirmar que é você, o navegador pede biometria, PIN ou chave física.'),
      ],
      enviar: async () => {
        const apelido = apelidoPasskeyValido(inp.value);
        if (apelido === null) throw `Informe um apelido de até ${APELIDO_PASSKEY_MAX} caracteres, sem caractere de controle.`;
        if (!globalThis.navigator || !navigator.credentials || typeof navigator.credentials.create !== 'function') {
          throw 'Este navegador não oferece suporte a Passkeys (WebAuthn). Use um navegador compatível em HTTPS.';
        }
        let ini;
        try {
          ini = await this.comTitular('conta.passkey_registrar', {}, (desafio) =>
            mudar('POST', `${C}/conta/passkeys/registrar/iniciar`, { desafio_id: desafio }).then((r) => obj(r.dados)));
        } catch (e) {
          throw erroPasskey(e, ctxErro);
        }
        if (!ini) return false;
        const desafioCerimonia = txt(ini.desafio_id);
        if (!desafioCerimonia || !ini.opcoes_webauthn) {
          throw 'O servidor não devolveu as opções de cadastro da Passkey.';
        }
        let cred;
        try {
          cred = await navigator.credentials.create({ publicKey: opcoesCriacaoPasskey(ini.opcoes_webauthn) });
        } catch (e) {
          throw erroPasskey(e, ctxErro);
        }
        if (!cred) throw 'Cadastro da Passkey não foi concluído pelo navegador.';
        const resposta = serializarRegistroPasskey(cred);
        const corpo = apelido ? { desafio_id: desafioCerimonia, resposta, apelido } : { desafio_id: desafioCerimonia, resposta };
        try {
          await mudar('POST', `${C}/conta/passkeys/registrar/concluir`, corpo);
        } catch (e) {
          throw erroPasskey(e, ctxErro);
        }
        avisar('Passkey cadastrada.');
        this.rec.carregar(true);
        return true;
      },
    });
  }

  async removerPasskey(pk, d) {
    const id = txt(pk && pk.id);
    if (!id || this._removendoPasskey === id) return;
    this._removendoPasskey = id;
    const dp = obj(d && d.dois_passos);
    const temPasskey = lista(d && d.passkeysLista).length > 0 || Number(d && d.passkeys) > 0;
    try {
      const res = await this.comTitular('conta.passkey_remover', { id }, (desafio) =>
        mudar('DELETE', `${C}/conta/passkeys/${enc(id)}`, { desafio_id: desafio }).then((r) => obj(r.dados)));
      if (!res) return;
      const derrubadas = Number(res.sessoes_encerradas) || 0;
      avisar(derrubadas > 0
        ? 'Passkey removida. As sessões ativas foram encerradas por segurança.'
        : 'Passkey removida.');
      this.rec.carregar(true);
    } catch (e) {
      avisar(erroPasskey(e, { acao: 'remover', doisPassosAtivo: !!dp.ativo, temPasskey }), true);
    } finally {
      if (this._removendoPasskey === id) this._removendoPasskey = null;
    }
  }

  /** `PATCH /api/v1/config/conta` só com `{ nome }` (CorpoConta, c3_conta.rs): 1..120 caracteres, sem controle; sem etag. */
  editarNome(d) {
    const inp = h('input.campo', { type: 'text', value: txt(d.nome), maxlength: String(NOME_CONTA_MAX), autocomplete: 'name', 'aria-label': 'Nome' });
    dialogoForm({
      titulo: 'Editar nome',
      corpo: [h('label.rotulo', 'Nome', inp)],
      enviar: async () => {
        const nome = nomeContaValido(inp.value);
        if (!nome) throw `Informe um nome de 1 a ${NOME_CONTA_MAX} caracteres.`;
        await mudar('PATCH', `${C}/conta`, { nome });
        avisar('Nome salvo.');
        this.rec.carregar(true);
      },
    });
  }

  async encerrar(s) {
    try {
      await mudar('DELETE', `${C}/conta/sessoes`, s ? { id: txt(s.id) } : { todas_exceto_atual: true });
      this.rec.carregar(true);
    } catch (e) { avisar(textoErro(e), true); }
  }

  async ativar2fa() {
    let ini;
    // api-v1.schema.json: `POST /config/conta/dois-passos/iniciar` devolve `otpauth_uri` e
    // `segredo_manual`; `.../confirmar` leva só `{ codigo }`. O botão só aparece sem fator ativo,
    // e aí o Rust (c3_conta.rs) não pede prova: o `desafio_id` (`conta.dois_passos_reconfigurar`)
    // é só de quem reconfigura um fator que já existe, e quem não tem fator não teria como dá-la.
    try { ini = obj((await mudar('POST', `${C}/conta/dois-passos/iniciar`, {})).dados); } catch (e) { avisar(textoErro(e), true); return; }
    const manual = txt(ini.segredo_manual);
    const codigo = h('input.campo.mono', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', 'aria-label': 'Código do autenticador' });
    dialogoForm({
      titulo: 'Ativar verificação em dois passos',
      rotuloOk: 'Confirmar',
      corpo: [
        h('p.apoio', ini.qr_modulos ? 'Leia o QR no autenticador e digite o código de 6 dígitos.' : 'No autenticador, adicione uma conta com a chave abaixo e digite o código de 6 dígitos.'),
        ini.qr_modulos ? blocoQr(ini.qr_modulos, 'QR do autenticador') : null,
        manual ? h('p', 'Chave: ', h('code.n4t-codigo.mono', seguro(manual)), ' ', botao('Copiar', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(manual, avisar))) : null,
        h('label.rotulo', 'Código', codigo),
      ],
      enviar: async () => {
        const { dados } = await mudar('POST', `${C}/conta/dois-passos/confirmar`, { codigo: codigo.value.trim() });
        codigo.value = '';
        this.mostrarCodigos(lista(dados.codigos_recuperacao));
        this.rec.carregar(true);
      },
    });
  }

  async novosCodigos() {
    const desafio = await obterDesafio('titular_reauth', { acao_codigo: 'conta.codigos_regenerar', alvo: {} });
    if (!desafio) return;
    try {
      const { dados } = await mudar('POST', `${C}/conta/dois-passos/codigos-recuperacao/regenerar`, { desafio_id: desafio });
      this.mostrarCodigos(lista(dados.codigos_recuperacao));
      this.rec.carregar(true);
    } catch (e) { avisar(textoErro(e), true); }
  }

  /** Os 8 códigos aparecem uma vez só; ao fechar, saem do DOM e da memória. */
  mostrarCodigos(codigos, aoFechar = null) {
    const lst = h('ol.n4t-codigos.mono', codigos.slice(0, 8).map((c) => h('li', txt(c))));
    dialogoForm({
      titulo: 'Códigos de reserva',
      rotuloOk: 'Guardei os códigos',
      corpo: [h('p.alerta', 'Guarde agora: estes 8 códigos não aparecem de novo. Cada um vale uma vez.'), lst,
        botao('Copiar os 8', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(codigos.join('\n'), avisar))],
      enviar: async () => {
        limpar(lst);
        codigos.length = 0;
        if (typeof aoFechar === 'function') await aoFechar();
      },
    });
  }

  trocarSenha() {
    // api-v1.schema.json: `POST /config/conta/senha` `{ senha_nova, desafio_id }`; a senha atual
    // entra na reautenticação do titular (`conta.senha_trocar`, alvo `{}`), não no corpo.
    const nova = campoSegredo('Senha nova', 'nova');
    const conf = campoSegredo('Repita a senha nova', 'conf');
    dialogoForm({
      titulo: 'Trocar senha',
      corpo: [nova.el, conf.el, h('p.apoio', 'No mínimo 12 caracteres. A senha atual é pedida na confirmação. As outras sessões são encerradas.')],
      enviar: async () => {
        if (nova.input.value.length < 12) throw 'A senha nova precisa de 12 caracteres ou mais.';
        if (nova.input.value.length > 128) throw 'A senha nova pode ter no máximo 128 caracteres.';
        if (nova.input.value !== conf.input.value) throw 'As duas senhas novas não batem.';
        const desafio = await obterDesafio('titular_reauth', { acao_codigo: 'conta.senha_trocar', alvo: {} });
        if (!desafio) return false;
        conf.lerEZerar();
        await mudar('POST', `${C}/conta/senha`, { senha_nova: nova.lerEZerar(), desafio_id: desafio });
        avisar('Senha trocada.');
        this.rec.carregar(true);
      },
    });
  }
}

// ---------------------------------------------------------------------------
// W-68.1 Pessoas e acessos
// ---------------------------------------------------------------------------
const CAPACIDADES_PADRAO = [
  ['Conversar e pedir trabalho aos agentes', true, true, false],
  ['Ver conversas e arquivos dos projetos atribuídos', true, true, true],
  ['Aprovar permissão comum', true, true, false],
  ['Subir para produção', true, false, false],
  ['Gerir pessoas, papéis e convites', true, false, false],
  ['Mudar onde roda, cópias e atualizações', true, false, false],
  ['Gerir rede e firewall', true, false, false],
];

export class PainelPessoas {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.rec = new Recurso(async (s) => {
      const [p, c, a] = await Promise.all([
        ler(`${C}/pessoas`, s),
        ler(`${C}/convites`, s).catch(() => ({ dados: { convites: [] } })),
        ler('/api/v1/areas?incluir_arquivadas=1', s).catch(() => ({ dados: { areas: [] } })),
      ]);
      return { ...p.dados, convites: lista(c.dados.convites), areas: lista(a.dados.areas) };
    }, { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoaCfg();
    return this.rec.render((d) => {
      const pessoas = lista(d.pessoas);
      const admins = pessoas.filter((p) => p.papel === 'administrador').length;
      const areas = lista(d.areas);
      // Projetos = áreas; o convite ainda usa a lista antiga se o servidor a mandar.
      const projetos = lista(d.projetos).length ? lista(d.projetos) : areas.filter((x) => !x.arquivada).map((x) => ({ id: txt(x.id), nome: txt(x.nome, x.id) }));
      const caps = lista(d.capacidades).length ? lista(d.capacidades).map((c) => [txt(c.acao), !!c.administrador, !!c.operador, !!c.somente_leitura]) : CAPACIDADES_PADRAO;
      const sim = (v) => h('td', { 'data-pode': v ? 'sim' : 'nao' }, v ? 'pode' : '—');
      return [
        cabSecao('Pessoas e acessos', admin ? 'Papel, acesso e projetos (áreas) de cada pessoa. Mudar o papel pede confirmação de Nível 3.' : 'Só administrador muda pessoas e convites.',
          admin ? botao('Convidar pessoa', { classe: 'primario', icone: 'novo', 'data-acao': 'convidar' }, () => this.convidar(projetos)) : null),
        h('div.n4t-grade', pessoas.map((p) => this.cartao(p, areas, admin, admins))),
        d.convites.length ? h('section.cartao.cfg-bloco', { 'aria-label': 'Convites pendentes' },
          h('h2', `Convites pendentes (${d.convites.length})`),
          tabela('Convites', ['E-mail', 'Papel', 'Vence', ''], d.convites.map((c) => h('tr', { 'data-convite': txt(c.id) },
            h('td.mono', seguro(c.email_mascarado || c.email)), h('td', txt(c.papel)), h('td', quando(c.expira_em)),
            h('td', admin ? h('div.acoes',
              botao('Reenviar', { classe: 'pequeno', 'data-acao': 'reenviar-convite' }, () => this.acaoConvite(c, 'POST', 'reenviar')),
              botao('Cancelar', { classe: 'perigo pequeno', 'data-acao': 'cancelar-convite' }, () => this.acaoConvite(c, 'DELETE', ''))) : null))))) : null,
        h('section.cartao.cfg-bloco', { 'aria-label': 'Matriz de capacidades' },
          h('h2', 'O que cada papel pode'),
          tabela('Matriz de capacidades', ['Ação', 'Administrador', 'Usuário (operador)', 'Usuário (somente leitura)'], caps.map(([a, x, y, z]) => h('tr', h('td', seguro(a)), sim(x), sim(y), sim(z))))),
      ];
    });
  }

  cartao(p, areas, admin, admins) {
    const eu = estado.eu && p.pessoa === estado.eu.pessoa;
    const unicoAdmin = p.papel === 'administrador' && admins <= 1;
    const suspensa = p.estado === 'suspensa';
    const selPapel = seletor(`Papel de ${txt(p.nome)}`, [['administrador', 'Administrador'], ['usuario', 'Usuário']], txt(p.papel, 'usuario'), { 'data-papel': txt(p.pessoa), disabled: !admin || unicoAdmin ? true : undefined });
    selPapel.addEventListener('change', () => this.mudarPapel(p, selPapel));
    return h('article.cartao.orq-card', { 'data-pessoa': txt(p.pessoa) },
      h('div.orq-card-cab', h('span.n4t-ini', { 'aria-hidden': 'true' }, iniciais(p.nome)), h('strong', seguro(p.nome, p.pessoa)), eu ? h('span.selo', 'tu') : null,
        suspensa ? h('span.selo', { 'data-estado-pessoa': 'suspensa' }, 'suspensa') : null,
        p.dois_passos ? h('span.selo.ok', '2FA') : h('span.selo', 'sem 2FA')),
      h('dl.n4t-meta',
        p.email_mascarado ? h('div', h('dt', 'E-mail'), h('dd.mono', seguro(p.email_mascarado))) : null,
        h('div', h('dt', 'Último acesso'), h('dd', quando(p.ultimo_acesso))),
        h('div', h('dt', 'Projetos'), h('dd', { 'data-projetos': txt(p.pessoa) }, areasDaPessoa(areas, p).map((x) => x.nome).join(', ') || 'nenhum'))),
      // Projetos são áreas (PUT /areas/{id}/membros); o perfil é o escopo_acesso, só leitura até o ajudante.
      h('div.n4t-filtros', h('label.rotulo', 'Papel', selPapel),
        // Perfil = escopo_acesso: completo | so_apps. Trocar dá 501 no Rust (c3_pessoas.rs, C3-18.3, ajudante).
        h('p', { 'data-escopo-pessoa': txt(p.pessoa) }, 'Acesso: ', p.escopo_acesso === 'so_apps' ? 'Só apps' : 'Completo'),
        admin ? botaoForaDeOnda('Mudar acesso', { classe: 'pequeno', acao: 'perfil-pessoa', nome: 'pessoa_perfil', motivo: MOTIVO_AJUDANTE }) : null),
      unicoAdmin ? h('p.apoio', 'Único administrador: não pode ser rebaixado.') : null,
      admin ? h('div.acoes',
        botao('Projetos', { classe: 'pequeno', 'data-acao': 'projetos-pessoa' }, () => this.projetos(p, areas)),
        botao('Ver histórico de ações', { classe: 'pequeno', 'data-acao': 'historico-pessoa' }, () => this.historico(p)),
        botao('Encerrar sessões', { classe: 'pequeno', 'data-acao': 'encerrar-sessoes-pessoa' }, async () => {
          try { await mudar('DELETE', `${C}/pessoas/${enc(p.pessoa)}/sessoes`, {}); avisar('Sessões encerradas.'); } catch (e) { avisar(textoErro(e), true); }
        }),
        !eu && !unicoAdmin && !suspensa ? botao('Revogar acesso', { classe: 'perigo pequeno', 'data-acao': 'revogar-pessoa' }, () => this.revogar(p)) : null) : null,
    );
  }

  async mudarPapel(p, sel) {
    const ok = await this.salvar(p, { papel: sel.value });
    if (!ok) sel.value = txt(p.papel);
  }

  /**
   * PATCH /config/pessoas/{pessoa} (editar_pessoa, c3_pessoas.rs): toda edição prova Nível 3
   * `pessoas.editar` com alvo = o corpo sem desafio_id + a pessoa. Sem etag_base (o servidor recusa com 400).
   */
  async salvar(p, campos) {
    const desafio = await obterDesafio('admin_nivel3', { acao_codigo: 'pessoas.editar', alvo: { ...campos, pessoa: txt(p.pessoa) } });
    if (!desafio) return false;
    try {
      await mudar('PATCH', `${C}/pessoas/${enc(p.pessoa)}`, { ...campos, desafio_id: desafio });
      this.rec.carregar(true);
      return true;
    } catch (e) {
      avisar(textoErro(e), true);
      this.rec.carregar(true);
      return false;
    }
  }

  /**
   * Revogar = suspender (C3:233, c3_pessoas.rs `suspender`): antes, a prévia de
   * `GET …/impacto-desativacao`; depois, Nível 3 `pessoas.suspender` com alvo `{ pessoa }` e
   * `POST …/suspender` só com `desafio_id` (409 `conta.ja_suspensa` se já estava).
   */
  async revogar(p) {
    const nome = txt(p.nome, p.pessoa);
    let prev;
    try { prev = resumoImpacto((await ler(`${C}/pessoas/${enc(p.pessoa)}/impacto-desativacao`)).dados); } catch (e) { avisar(textoErro(e), true); return; }
    dialogoForm({
      titulo: `Revogar o acesso de ${nome}?`,
      rotuloOk: 'Suspender acesso',
      perigo: true,
      corpo: [
        h('p.apoio', 'A conta fica suspensa: não entra mais e as sessões caem. Dá para reativar depois; nada é apagado.'),
        h('ul', { 'data-impacto': txt(p.pessoa) }, prev.linhas.map((l) => h('li', l))),
        prev.chaves.length ? h('p.alerta', { role: 'note', 'data-chaves-rotacionar': '' }, `Troque depois as chaves que ${nome} via: ${prev.chaves.join(', ')}.`) : null,
      ],
      enviar: async () => {
        try {
          const r = await comNivel3Cfg('pessoas.suspender', { pessoa: txt(p.pessoa) },
            (d) => mudar('POST', `${C}/pessoas/${enc(p.pessoa)}/suspender`, { desafio_id: d }).then((x) => x.dados));
          if (!r) return false;
          avisar(textoSuspensao(nome, r));
          return true;
        } finally {
          this.rec.carregar(true);
        }
      },
    });
  }

  /**
   * Projetos = áreas: uma caixa por área ativa, com o papel na área. Gravar é um
   * `PUT /api/v1/areas/{id}/membros` `{etag_base, membros, desafio_id}` por área que mudou (A4: `etag_base` =
   * `etag_membros` da releitura), cada um com o Nível 3 `areas.membros_definir` de alvo `{etag_base, membros, area}`
   * (o corpo sem `desafio_id` + a área, c3_admin.rs).
   */
  projetos(p, areas) {
    const nome = txt(p.nome, p.pessoa);
    const ativas = lista(areas).filter((a) => !a.arquivada);
    const atuais = new Map(areasDaPessoa(ativas, p).map((x) => [x.id, x.papel_area]));
    const soApps = p.escopo_acesso === 'so_apps';
    const linhas = ativas.map((a) => {
      const id = txt(a.id);
      const caixa = h('input', { type: 'checkbox', 'data-area': id, checked: atuais.has(id) ? true : undefined, disabled: soApps ? true : undefined });
      const papel = seletor(`Papel de ${nome} em ${txt(a.nome, id)}`, PAPEIS_AREA, atuais.get(id) || 'operador', { 'data-papel-area': id, disabled: soApps ? true : undefined });
      return { id, caixa, papel, el: h('div.n4t-linha', h('label', caixa, ' ', seguro(a.nome, id)), papel) };
    });
    dialogoForm({
      titulo: `Projetos de ${nome}`,
      rotuloOk: 'Salvar projetos',
      corpo: [
        h('p.apoio', soApps ? 'Conta só de apps não entra em área.' : 'Cada área que mudar pede uma confirmação de Nível 3.'),
        ativas.length ? linhas.map((l) => l.el) : h('p.apoio', 'Nenhuma área ativa.'),
      ],
      enviar: async () => {
        if (soApps) return true;
        const escolha = new Map(linhas.map((l) => [l.id, l.caixa.checked ? l.papel.value : null]));
        let feitas = [];
        try {
          feitas = await executarProjetos(ativas, p, escolha, {
            reler: (id) => ler(`/api/v1/areas/${enc(id)}`).then((x) => obj(x.dados).area),
            // A4: alvo = corpo sem desafio_id + area, com o etag_base da releitura.
            gravar: (passo) => comNivel3Cfg('areas.membros_definir', { etag_base: passo.etag_base, membros: passo.membros, area: passo.area },
              (d) => mudar('PUT', `/api/v1/areas/${enc(passo.area)}/membros`, { etag_base: passo.etag_base, membros: passo.membros, desafio_id: d }).then((x) => x.dados)),
            avisarMudou: (n) => confirmarDestrutivo({
              titulo: `A área ${n} mudou`,
              texto: `Alguém mudou os membros de ${n} depois que você abriu esta tela. A gravação parte da lista atual e mantém essas mudanças. Confira e grave.`,
              rotuloOk: 'Gravar sobre a lista atual',
            }),
          });
        } catch (e) {
          const ja = lista(e && e.feitas);
          const msg = e && e.texto ? e.texto : textoErro(e);
          throw `${msg}${ja.length ? ` Já gravadas: ${ja.join(', ')}.` : ''}`;
        } finally {
          this.rec.carregar(true);
        }
        if (feitas.length) avisar(`Projetos de ${nome} salvos (${feitas.join(', ')}).`);
        return true;
      },
    });
  }

  async historico(p) {
    let linhas = [];
    try { linhas = lista((await ler(`${C}/pessoas/${enc(p.pessoa)}/historico`)).dados.acoes); } catch (e) { avisar(textoErro(e), true); return; }
    dialogoForm({
      titulo: `Histórico de ${txt(p.nome)}`,
      rotuloOk: 'Fechar',
      classe: 'n4t-dlg-largo',
      corpo: [linhas.length ? tabela('Ações', ['Quando', 'Ação', 'Onde'], linhas.slice(0, 200).map((a) => h('tr', h('td', quando(a.em)), h('td', seguro(a.acao)), h('td', seguro(a.alvo, '—'))))) : h('p.apoio', 'Sem ações registradas.')],
      enviar: async () => {},
    });
  }

  async acaoConvite(c, metodo, sufixo) {
    try {
      await mudar(metodo, `${C}/convites/${enc(c.id)}${sufixo ? `/${sufixo}` : ''}`, {});
      avisar(sufixo ? 'Convite reenviado.' : 'Convite cancelado.');
      this.rec.carregar(true);
    } catch (e) { avisar(textoErro(e), true); }
  }

  convidar(projetos) {
    const email = h('input.campo', { type: 'email', autocomplete: 'off', maxlength: '254', 'aria-label': 'E-mail' });
    let papel = 'usuario';
    let perfil = 'operador';
    const caixas = projetos.map((x) => {
      const cb = h('input', { type: 'checkbox', value: txt(x.id) });
      return [cb, h('label.n4t-check', cb, ' ', seguro(x.nome, x.id))];
    });
    dialogoForm({
      titulo: 'Convidar pessoa',
      rotuloOk: 'Mandar convite',
      corpo: [
        h('label.rotulo', 'E-mail', email),
        h('label.rotulo', 'Papel', segmentos('Papel', [['usuario', 'Usuário'], ['administrador', 'Administrador']], papel, (v) => { papel = v; }, 'papel-convite')),
        h('label.rotulo', 'Perfil', segmentos('Perfil', [['operador', 'Operador'], ['somente_leitura', 'Somente leitura']], perfil, (v) => { perfil = v; }, 'perfil-convite')),
        caixas.length ? h('fieldset.n4t-fieldset', h('legend', 'Projetos'), ...caixas.map((c) => c[1])) : null,
        h('p.apoio', 'O convite vale 7 dias.'),
      ],
      enviar: async () => {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim())) throw 'E-mail inválido.';
        let desafio;
        const corpo = { email: email.value.trim(), papel, perfil, projetos: caixas.filter((c) => c[0].checked).map((c) => c[0].value) };
        if (papel === 'administrador') {
          desafio = await obterDesafio('admin_nivel3', { acao_codigo: 'convites.criar', alvo: corpo });
          if (!desafio) return false;
        }
        await mudar('POST', `${C}/convites`, { ...corpo, desafio_id: desafio });
        avisar('Convite mandado.');
        this.rec.carregar(true);
      },
    });
  }
}

// ---------------------------------------------------------------------------
// W-68.2 Avisos e aparelhos
// ---------------------------------------------------------------------------
const GATILHOS = [
  ['permissao', 'Permissão pedida'], ['duvida', 'Dúvida de agente'], ['entrega', 'Entrega pronta'], ['rotina_falhou', 'Rotina falhou'],
  ['conversa_parada', 'Conversa parada'], ['limite_conta', 'Conta no limite'], ['atualizacao', 'Atualização'], ['resposta_colega', 'Resposta de colega'],
];
const TIMBRES = [['sino', 'Sino'], ['gota', 'Gota'], ['madeira', 'Madeira']];
const FREQ_TIMBRE = { sino: 880, gota: 660, madeira: 330 };

export class PainelAvisos {
  /** `obter`: cerimônia do desafio (padrão `obterDesafio`; o teste injeta a do mundo simulado). */
  constructor({ aoMudar, obter }) {
    carregarCssN4();
    this.obter = obter || obterDesafio;
    this.rec = new Recurso(async (s) => {
      const [a, ap] = await Promise.all([ler(`${C}/avisos`, s), ler('/api/v1/aparelhos', s).catch(() => ({ dados: { aparelhos: [] } }))]);
      return { ...a.dados, aparelhos: lista(ap.dados.aparelhos) };
    }, { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    return this.rec.render((d) => {
      const cfg = {
        navegador: !!d.navegador,
        resumo_email: txt(d.resumo_email, 'nunca'),
        gatilhos: JSON.parse(JSON.stringify(obj(d.gatilhos))),
        silencio: { ligado: false, inicio: '22:00', fim: '07:00', excecoes_criticas: true, ...obj(d.silencio) },
        som: { ligado: true, timbre: 'sino', ...obj(d.som) },
      };
      const barraSalvar = criarBarraSalvar({
        rotuloSalvar: 'Salvar avisos',
        dataAcao: 'salvar-avisos',
        aoSalvar: async () => {
          const ok = await salvar();
          if (ok) barraSalvar.marcarSalvo();
        },
        aoDescartar: () => this.rec.carregar(true),
      });
      const salvar = async () => {
        try {
          await mudar('PUT', `${C}/avisos`, { ...cfg, etag_base: txt(d.etag) });
          avisar('Avisos salvos.');
          this.rec.carregar(true);
          return true;
        } catch (e) { avisar(textoErro(e), true); return false; }
      };
      const permNav = typeof Notification === 'function' ? Notification.permission : 'indisponivel';
      const ini = h('input.campo', { type: 'time', value: txt(cfg.silencio.inicio), 'aria-label': 'Início do silêncio' });
      const fim = h('input.campo', { type: 'time', value: txt(cfg.silencio.fim), 'aria-label': 'Fim do silêncio' });
      ini.addEventListener('change', () => { cfg.silencio.inicio = ini.value; barraSalvar.marcarSujo(true); });
      fim.addEventListener('change', () => { cfg.silencio.fim = fim.value; barraSalvar.marcarSujo(true); });
      const selTimbre = seletor('Timbre', TIMBRES, cfg.som.timbre);
      selTimbre.addEventListener('change', () => { cfg.som.timbre = selTimbre.value; barraSalvar.marcarSujo(true); });
      const cel = (g, canal) => {
        const cb = h('input', { type: 'checkbox', checked: obj(cfg.gatilhos[g])[canal] ? true : undefined, 'aria-label': `${g} por ${canal}`, 'data-gatilho': `${g}:${canal}` });
        cb.addEventListener('change', () => { cfg.gatilhos[g] = { ...obj(cfg.gatilhos[g]), [canal]: cb.checked }; barraSalvar.marcarSujo(true); });
        return h('td', cb);
      };
      return [
        h('section.cartao.cfg-bloco', { 'aria-label': 'Canais' },
          h('h2', 'Canais de entrega'),
          h('div.n4t-linha', h('span', 'Notificações neste navegador'), interruptor('Notificações neste navegador', cfg.navegador, async (v) => {
            if (v && typeof Notification === 'function' && Notification.permission !== 'granted') {
              const r = await Notification.requestPermission();
              if (r !== 'granted') { avisar('O navegador não deu permissão.', true); return false; }
            }
            cfg.navegador = v;
            barraSalvar.marcarSujo(true);
            return true;
          }, { id: 'navegador' })),
          h('p.apoio', `Permissão do navegador: ${permNav === 'granted' ? 'concedida' : permNav === 'denied' ? 'negada' : permNav === 'default' ? 'não pedida' : 'indisponível'}.`),
          h('label.rotulo', 'Resumo por e-mail', segmentos('Resumo por e-mail', [['nunca', 'Nunca'], ['diario', 'Diário'], ['semanal', 'Semanal']], cfg.resumo_email, (v) => { cfg.resumo_email = v; barraSalvar.marcarSujo(true); }, 'resumo-email')),
        ),
        this.blocoAparelhos(d.aparelhos),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Gatilhos' },
          h('h2', 'O que avisa'),
          tabela('Gatilhos notificáveis', ['Gatilho', 'Aparelhos e navegador', 'E-mail'], GATILHOS.map(([g, rot]) => h('tr', { 'data-gatilho-linha': g }, h('td', rot), cel(g, 'push'), cel(g, 'email'))))),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Não perturbe' },
          h('h2', 'Não perturbe'),
          h('div.n4t-linha', h('span', 'Janela de silêncio'), interruptor('Janela de silêncio', cfg.silencio.ligado, (v) => { cfg.silencio.ligado = v; barraSalvar.marcarSujo(true); }, { id: 'silencio' })),
          h('div.n4t-filtros', h('label.rotulo', 'Das', ini), h('label.rotulo', 'Até', fim)),
          h('p.apoio', 'No fuso da empresa.'),
          h('div.n4t-linha', h('span', 'Permissões e falhas críticas de subida avisam mesmo assim'), interruptor('Exceção para críticos', cfg.silencio.excecoes_criticas, (v) => { cfg.silencio.excecoes_criticas = v; barraSalvar.marcarSujo(true); }, { id: 'excecoes' })),
        ),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Som' },
          h('h2', 'Som'),
          h('div.n4t-linha', h('span', 'Alerta sonoro'), interruptor('Alerta sonoro', cfg.som.ligado, (v) => { cfg.som.ligado = v; barraSalvar.marcarSujo(true); }, { id: 'som' })),
          h('div.n4t-filtros', h('label.rotulo', 'Timbre', selTimbre), botao('Ouvir', { classe: 'pequeno', 'data-acao': 'testar-som' }, () => tocar(cfg.som.timbre)))),
        barraSalvar.el,
      ];
    });
  }

  blocoAparelhos(aparelhos) {
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Aparelhos' },
      cabSecao('Aparelhos', 'Celulares e computadores pareados. Push só por canal oficial (APNs, FCM ou Web Push).',
        botao('Parear aparelho', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'parear-aparelho' }, () => this.parear())),
      aparelhos.length
        ? tabela('Aparelhos pareados', ['Aparelho', 'Escopo', 'Último uso', ''], aparelhos.map((a) => h('tr', { 'data-aparelho': txt(a.id) },
          h('td', seguro(a.nome, 'aparelho'), ' ', h('span.apoio', txt(a.plataforma))), h('td', seloEstado(txt(a.escopo, 'operacao'))), h('td', quando(a.ultimo_uso)),
          h('td', h('div.acoes',
            botao('Enviar teste', { classe: 'pequeno', 'data-acao': 'testar-aparelho' }, async () => {
              try { await mudar('POST', `${C}/avisos/aparelhos`, { acao: 'teste', aparelho_id: txt(a.id) }); avisar('Teste mandado.'); } catch (e) { avisar(textoErro(e), true); }
            }),
            a.atual ? null : botao('Desparear', { classe: 'perigo pequeno', 'data-acao': 'desparear' }, async () => {
              const ok = await confirmarDestrutivo({ titulo: `Desparear ${txt(a.nome)}?`, texto: 'O aparelho perde o acesso na hora.', rotuloOk: 'Desparear' });
              if (!ok) return;
              try { await mudar('POST', `/api/v1/aparelhos/${enc(a.id)}/revogar`, {}); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
            }))))))
        : h('div.n4t-vazio-cta',
          h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhum aparelho pareado ainda.'),
          botao('Parear primeiro aparelho', { classe: 'pequeno', 'data-acao': 'parear-aparelho-vazio' }, () => this.parear()),
        ));
  }

  async parear() {
    let escopo = 'operacao';
    const admin = souAdminPessoaCfg();
    const avisoAdmin = h('p.alerta', { role: 'note', hidden: true, 'data-aviso': 'parear-admin' },
      'Aparelho de administração aprova ações de administrador, como mudar pessoas, rede e chaves do time. Confirmar pede Nível 3 com a tua Passkey.');
    const escolha = await new Promise((ok) => {
      let feito = null;
      const dlg = dialogoForm({
        titulo: 'Parear aparelho',
        rotuloOk: 'Gerar QR',
        corpo: [
          h('p.apoio', 'Escopo operação aprova o comum.'),
          // m1_aparelhos.rs: `admin` exige Nível 3 na confirmação (alvo lido em GET parear/{id}); só
          // administrador pessoa vê a opção (aparelho admin só herda o papel de conta administradora).
          segmentos('Escopo do aparelho', admin ? [['operacao', 'Operação'], ['admin', 'Administração']] : [['operacao', 'Operação']], escopo, (v) => {
            escopo = v;
            avisoAdmin.hidden = v !== 'admin';
          }, 'escopo-aparelho'),
          avisoAdmin,
        ],
        enviar: async () => { feito = escopo; },
      });
      dlg.addEventListener('close', () => ok(feito));
    });
    if (!escolha) return;
    let p;
    // CorpoParear (m1_aparelhos.rs, deny_unknown_fields): só `escopo_sugerido`.
    try { p = (await mudar('POST', '/api/v1/aparelhos/parear', { escopo_sugerido: escolha })).dados; } catch (e) { avisar(erroPareamento(e).texto, true); return; }
    const qr = blocoQr(p.qr_modulos, 'QR de pareamento');
    const qrBox = h('div.n4t-qr-box', qr);
    const sas = h('input.campo.mono', { type: 'text', inputmode: 'numeric', maxlength: '4', autocomplete: 'off', 'aria-label': 'Código de 4 dígitos que o aparelho mostrou' });
    const some = p.qr_some_em || new Date(Date.now() + 60000).toISOString();
    // I (CM-10): o aparelho declara nome e plataforma no início do pareamento; a tela os LÊ em
    // GET /aparelhos/parear/{id} e mostra ao lado do SAS (texto de fora: só textContent, via seguro/M-73).
    // O confirmar continua {sas, escopo}.
    const aparelho = h('div.n4t-pareamento-aparelho', { 'data-pareamento': 'aparelho', 'aria-live': 'polite' },
      h('p.apoio', 'Quando o aparelho mostrar o número, o nome e a plataforma dele aparecem aqui para conferir.'));
    let lido = false;
    let lendo = null;
    let pedidoLido = {};
    const carregarPedido = () => lendo || (lendo = (async () => {
      try {
        const d = obj((await ler(`/api/v1/aparelhos/parear/${enc(p.desafio_id)}`)).dados);
        pedidoLido = d;
        limpar(aparelho,
          h('dl.n4t-meta',
            h('div', h('dt', 'Aparelho'), h('dd', { 'data-pareamento': 'nome' }, seguro(d.nome, 'sem nome'))),
            h('div', h('dt', 'Plataforma'), h('dd', { 'data-pareamento': 'plataforma' }, seguro(d.plataforma, 'desconhecida')))),
          h('p.apoio', 'Confira se é o teu aparelho antes de confirmar.'));
        lido = true;
      } catch (e) {
        const texto = e && e.codigo === 'pareamento_fase_invalida'
          ? 'O aparelho ainda não leu o QR ou o código curto. Espere ele mostrar o número.'
          : erroPareamento(e).texto;
        limpar(aparelho, h('p.alerta', texto));
      } finally { lendo = null; }
    })());
    sas.addEventListener('input', () => { if (!lido && /^\d{4}$/.test(sas.value.trim())) carregarPedido(); });
    const dlg = dialogoForm({
      titulo: 'Parear aparelho',
      rotuloOk: 'Confirmar pareamento',
      corpo: [
        h('p.apoio', 'Abra o app no celular e leia o QR. Ou digite o código curto.'),
        qrBox,
        h('p', 'QR some em ', contagem(some, () => limpar(qrBox, h('p.apoio', 'QR expirou; use o código curto ou gere outro.'))), '.'),
        p.codigo_curto ? h('p', 'Código curto: ', h('code.n4t-codigo', seguro(p.codigo_curto))) : null,
        h('label.rotulo', 'Digite o número de 4 dígitos que o aparelho mostrar', sas),
        aparelho,
      ],
      enviar: async () => {
        if (!/^\d{4}$/.test(sas.value.trim())) throw 'Digite os 4 dígitos que aparecem no aparelho.';
        // Sem nome e plataforma na tela, não confirma: lê primeiro e deixa a pessoa conferir.
        if (!lido) {
          await carregarPedido();
          if (!lido) throw 'Não deu para ler o pedido do aparelho; confira acima.';
          return false;
        }
        // CorpoConfirmar (deny_unknown_fields): {sas, escopo, desafio_nivel3_id?}; o Rust não recebe nome.
        // Nível 3 (admin, ou pedido que nasceu admin): desafio `admin_nivel3` com a `acao_codigo` e o
        // `alvo` exatos que o GET trouxe para o escopo escolhido (m1_aparelhos.rs `alvos_nivel3`).
        const corpo = { sas: sas.value.trim(), escopo: escolha };
        const n3 = obj(pedidoLido.nivel3);
        const alvoN3 = obj(n3.alvos)[escolha];
        if (alvoN3) {
          const d3 = await this.obter('admin_nivel3', { acao_codigo: txt(n3.acao_codigo, 'aparelhos.parear'), alvo: alvoN3 });
          if (!d3) return false;
          corpo.desafio_nivel3_id = d3;
        } else if (escolha === 'admin') {
          throw 'O servidor não mandou a confirmação de Nível 3 deste pedido; gere outro código.';
        }
        try {
          await mudar('POST', `/api/v1/aparelhos/parear/${enc(p.desafio_id)}/confirmar`, corpo);
        } catch (e) {
          if (e && e.codigo === 'auth.passkey_ausente') throw 'Cadastre uma Passkey na tua conta antes de parear um aparelho de administração.';
          const r = erroPareamento(e);
          if (r.fechar) { sas.disabled = true; limpar(qrBox, h('p.apoio', 'Pedido encerrado; gere outro código.')); }
          throw r.texto;
        }
        avisar('Aparelho pareado.');
        this.rec.carregar(true);
      },
    });
    dlg.addEventListener('close', () => limpar(qrBox));
  }
}

let ctxSom = null;
function tocar(timbre) {
  try {
    const AC = globalThis.AudioContext || globalThis.webkitAudioContext;
    if (!AC) return;
    ctxSom = ctxSom || new AC();
    const o = ctxSom.createOscillator();
    const g = ctxSom.createGain();
    o.frequency.value = FREQ_TIMBRE[timbre] || 660;
    g.gain.setValueAtTime(0.15, ctxSom.currentTime);
    g.gain.exponentialRampToValueAtTime(0.001, ctxSom.currentTime + 0.5);
    o.connect(g).connect(ctxSom.destination);
    o.start();
    o.stop(ctxSom.currentTime + 0.5);
  } catch { /* sem áudio: o teste só não toca */ }
}

// ---------------------------------------------------------------------------
// W-69.2 Roteador e permissões
// ---------------------------------------------------------------------------
const MODOS = [
  ['pergunta_sempre', 'Perguntar sempre (padrão seguro)'],
  ['aceita_edicoes', 'Aceitar edições'],
  ['planejamento', 'Só planejar'],
  ['sem_permissao', 'Sem pedir permissão'],
];

export function coletarModelosRoteador(r, orqEstado = estado.orqEstado, nos = estado.nos) {
  const mapa = new Map();
  const adicionar = (valor, nome) => {
    const v = txt(valor).trim();
    if (!v) return;
    const n = txt(nome).trim();
    if (!mapa.has(v)) {
      mapa.set(v, n && n !== v ? `${n} (${v})` : v);
    } else if (n && n !== v && mapa.get(v) === v) {
      mapa.set(v, `${n} (${v})`);
    }
  };
  for (const m of lista(r && r.modelos_disponiveis)) {
    if (typeof m === 'string') adicionar(m, m);
    else if (m && typeof m === 'object') adicionar(m.valor || m.id, m.nome || m.rotulo);
  }
  const ops = orqEstado && orqEstado.roteador && orqEstado.roteador.opcoes;
  if (ops && typeof ops === 'object') {
    for (const m of lista(ops.modelos_roteador || ops.modelosRoteador)) {
      if (typeof m === 'string') adicionar(m, m);
      else if (m && typeof m === 'object') adicionar(m.valor || m.id, m.nome || m.rotulo);
    }
    for (const m of lista(ops.modelos_tarefa || ops.modelosTarefa)) {
      if (typeof m === 'string') adicionar(m, m);
      else if (m && typeof m === 'object') adicionar(m.valor || m.id, m.nome || m.rotulo);
    }
  }
  for (const no of lista(nos)) {
    for (const ag of lista(obj(no && no.ultimo_estado).agentes)) {
      const agId = txt(ag && (ag.agente || ag.provedor)).trim();
      for (const m of lista(ag && ag.modelos)) {
        if (typeof m === 'string') {
          const s = m.trim();
          if (!s) continue;
          const val = !s.includes('/') && agId && agId !== 'claude' ? `${agId}/${s}` : s;
          adicionar(val, s);
        } else if (m && typeof m === 'object') {
          const raw = txt(m.valor || m.id || m.modelo).trim();
          if (!raw) continue;
          const val = !raw.includes('/') && agId && agId !== 'claude' ? `${agId}/${raw}` : raw;
          adicionar(val, txt(m.nome || m.rotulo || raw));
        }
      }
    }
  }
  const atual = txt(r && r.modelo).trim();
  if (atual) adicionar(atual, atual);
  // Deduplica entradas nuas (ex.: "gemini-4-hydrogen") quando já existe variante com provedor
  // ("antigravity/gemini-4-hydrogen"), preservando apenas se o valor salvo atual for o nu.
  const chavesComBarra = [...mapa.keys()].filter((k) => k.includes('/'));
  const sufixosComProvedor = new Set(chavesComBarra.map((k) => k.slice(k.indexOf('/') + 1).toLowerCase()));
  for (const k of [...mapa.keys()]) {
    if (!k.includes('/') && k !== atual && sufixosComProvedor.has(k.toLowerCase())) {
      mapa.delete(k);
    }
  }
  return [...mapa.entries()];
}

export class PainelTrabalho {
  constructor({ aoMudar, aoIrSecao }) {
    carregarCssN4();
    this.aoIrSecao = aoIrSecao;
    this.rec = new Recurso((s) => ler(`${C}/roteador`, s).then((x) => x.dados), { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoaCfg();
    return this.rec.render((d) => {
      const r = { modelo: '', incluir_fora_caixa: false, segundo_plano: true, carregar_config_do_projeto: false, admin_chat_direto: false, ...obj(d.roteador) };
      const rec = { retomar_apos_min: 30, lembrete_fechamento: true, contingencia_cota: true, ...obj(d.recuperacao) };
      let modo = MODOS.some((m) => m[0] === d.classe_modo) ? d.classe_modo : 'pergunta_sempre';
      const limites = lista(d.limites_maquina).map((l) => ({ ...l, max_sessoes: Number(l.max_sessoes) || 1 }));
      const travado = !admin;
      const barraSalvar = travado ? null : criarBarraSalvar({
        rotuloSalvar: 'Salvar',
        dataAcao: 'salvar-roteador',
        aoSalvar: async () => {
          try {
            await mudar('PUT', `${C}/roteador`, { roteador: { modelo: r.modelo, incluir_fora_caixa: r.incluir_fora_caixa, segundo_plano: r.segundo_plano, carregar_config_do_projeto: !!r.carregar_config_do_projeto, admin_chat_direto: !!r.admin_chat_direto }, classe_modo: modo, recuperacao: rec, limites_maquina: limites.map((l) => ({ no_id: l.no_id, max_sessoes: l.max_sessoes })), etag_base: txt(d.etag) });
            barraSalvar.marcarSalvo();
            avisar('Salvo.');
            this.rec.carregar(true);
          } catch (e) { avisar(textoErro(e), true); if (e && e.status === 409) this.rec.carregar(true); }
        },
        aoDescartar: () => this.rec.carregar(true),
      });
      const marcarSujo = () => { if (barraSalvar) barraSalvar.marcarSujo(true); };
      const opcoesModelo = coletarModelosRoteador(r, estado.orqEstado, estado.nos);
      const selModelo = seletor('Modelo de triagem', opcoesModelo, txt(r.modelo), { disabled: travado ? true : undefined });
      selModelo.addEventListener('change', () => { r.modelo = selModelo.value; marcarSujo(); });
      const sw = (rot, alvo, chave, id) => h('div.n4t-linha', h('span', rot), interruptor(rot, !!alvo[chave], (v) => { alvo[chave] = v; marcarSujo(); }, { id, desligado: travado }));
      const retomar = h('input.campo.num', { type: 'number', min: '5', max: '1440', value: String(rec.retomar_apos_min), 'aria-label': 'Retomar após (minutos)', disabled: travado ? true : undefined });
      retomar.addEventListener('change', () => { rec.retomar_apos_min = Math.max(5, Math.min(1440, Number(retomar.value) || 30)); marcarSujo(); });
      const grupoModo = segmentos('Permissão padrão de novas conversas', MODOS, modo, async (v) => {
        if (v === 'sem_permissao') {
          const ok = await confirmarDestrutivo({ titulo: 'Conversas novas sem pedir permissão?', texto: 'O agente age sem perguntar no dia a dia. Subir para produção, gastar, enviar para fora, apagar dados e mudar conta ou sistema continuam pedindo confirmação.', rotuloOk: 'Entendi, usar assim' });
          if (!ok) return false;
        }
        modo = v;
        marcarSujo();
        return true;
      }, 'classe-modo');
      if (travado) for (const b of grupoModo.querySelectorAll('button')) b.disabled = true;
      return [
        cabSecao('Roteador e permissões', travado ? 'Só administrador muda estes ajustes.' : 'Como o trabalho entra e com que permissão as conversas nascem.'),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Roteador' },
          h('h2', 'Roteador'),
          h('label.rotulo', 'Modelo leve de triagem', selModelo),
          sw('Incluir conversas criadas fora da Caixa', r, 'incluir_fora_caixa', 'fora-caixa'),
          sw('Entregar em segundo plano, sem janela aberta', r, 'segundo_plano', 'segundo-plano'),
          sw('Carregar CLAUDE.md, AGENTS.md e .mcp.json das pastas de projeto (áreas confiáveis)', r, 'carregar_config_do_projeto', 'config-projeto'),
          h('p.apoio', { role: 'note' }, 'Por segurança, começa desligado e deve ser ligado só em pastas confiáveis.'),
          h('div.n4t-linha',
            h('span', 'Permitir alterações administrativas diretas pelo chat/Caixa (sem aprovação em Por ti)'),
            interruptor('Permitir alterações administrativas diretas pelo chat/Caixa', !!r.admin_chat_direto, async (v) => {
              if (v && !r.admin_chat_direto) {
                const ok = await confirmarDestrutivo({
                  titulo: 'Alterações administrativas diretas pelo chat?',
                  texto: 'Agentes em conversas de administrador poderão criar, editar e remover conexões (ex.: proxies) direto, sem confirmação extra em Por ti › Envios. Auditoria permanece ligada; rotinas e MCP externo continuam bloqueados.',
                  rotuloOk: 'Ativar modo direto',
                });
                if (!ok) {
                  const el = document.getElementById('admin-chat-direto');
                  if (el) { el.checked = false; el.setAttribute('aria-checked', 'false'); }
                  return false;
                }
              }
              r.admin_chat_direto = !!v;
              marcarSujo();
              return true;
            }, { id: 'admin-chat-direto', desligado: travado })),
          h('p.apoio', { role: 'note' }, 'Desligado (padrão): toda alteração administrativa pedida no chat gera confirmação em 1 clique em Por ti › Envios.')),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Permissão padrão' },
          h('h2', 'Permissão padrão de novas conversas'),
          grupoModo,
          h('p.n4t-faixa-segura', { role: 'note' }, 'Em qualquer modo, subir para produção, gastar dinheiro, enviar para fora, apagar dados e mudar conta ou sistema sempre pedem a tua confirmação.'),
          this.aoIrSecao ? h('div.acoes', botao('Gerenciar filtros de comandos SSH, conectores e sessões', { classe: 'pequeno fantasma', 'data-acao': 'ir-filtros-revisao' }, () => this.aoIrSecao('filtros-revisao'))) : null),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Recuperação automática' },
          h('h2', 'Recuperação automática'),
          h('label.rotulo', 'Retomar conversa parada depois de (min)', retomar),
          sw('Lembrar de fechar o turno', rec, 'lembrete_fechamento', 'lembrete'),
          sw('Seguir em outra conta quando a cota acabar', rec, 'contingencia_cota', 'contingencia')),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Limites por máquina' },
          h('h2', 'Conversas ao mesmo tempo por máquina'),
          limites.length
            ? h('ul.lista', limites.map((l) => this.linhaLimite(l, travado, marcarSujo)))
            : h('div.n4t-vazio-cta',
              h('p.apoio', 'Nenhuma máquina conectada.'),
              h('a.botao.pequeno', { href: '/conexoes/servidores/parear', 'data-acao': 'parear-maquina-limites' }, 'Parear máquina'),
            )),
        barraSalvar ? barraSalvar.el : null,
      ];
    });
  }

  linhaLimite(l, travado, aoMudar) {
    const min = Number(l.min) || 1;
    const max = Number(l.max) || 16;
    const valor = h('output.num.n4t-valor', { 'aria-live': 'polite' }, String(l.max_sessoes));
    const seloAlterado = h('span.n4t-inline-salvo', { hidden: true, 'data-limite-alterado': txt(l.no_id) }, 'Alterado');
    const nomeMaq = rotuloNo(estado.nos.find((n) => n && n.no === l.no_id)) || l.maquina; // Leo
    const menos = botao('−', { classe: 'pequeno', rotuloAria: `Menos uma conversa em ${txt(nomeMaq, l.no_id)}`, 'data-acao': 'limite-menos', disabled: travado || l.max_sessoes <= min ? true : undefined });
    const mais = botao('+', { classe: 'pequeno', rotuloAria: `Mais uma conversa em ${txt(nomeMaq, l.no_id)}`, 'data-acao': 'limite-mais', disabled: travado || l.max_sessoes >= max ? true : undefined });
    const passo = (d) => {
      l.max_sessoes = Math.max(min, Math.min(max, l.max_sessoes + d));
      valor.textContent = String(l.max_sessoes);
      menos.disabled = l.max_sessoes <= min;
      mais.disabled = l.max_sessoes >= max;
      seloAlterado.hidden = false;
      if (aoMudar) aoMudar();
    };
    menos.addEventListener('click', () => passo(-1));
    mais.addEventListener('click', () => passo(1));
    return h('li.n4t-linha', { 'data-limite-no': txt(l.no_id) }, h('span', seguro(nomeMaq, l.no_id), h('span.apoio', ` (${min}–${max})`), ' ', seloAlterado), h('span.n4t-passo', menos, valor, mais));
  }
}

// ---------------------------------------------------------------------------
// W-69.3 Voz (Transcrição STT + Leitura em voz alta TTS)
// ---------------------------------------------------------------------------
const MODOS_STT = [['auto', 'Automático'], ['local', 'Local'], ['api', 'Chave de API']];
const PROVS_STT_FALLBACK = [
  ['local', 'Modelo local no servidor'],
  ['assemblyai', 'AssemblyAI'],
  ['elevenlabs', 'ElevenLabs (Scribe)'],
  ['openai', 'OpenAI (Whisper / GPT-4o)'],
  ['groq', 'Groq (Whisper Turbo)'],
  ['deepgram', 'Deepgram (Nova)'],
  ['gemini', 'Google Gemini (Áudio)'],
];
const MODOS_TTS = [['navegador', 'Voz do navegador'], ['api', 'Chave de API'], ['desligado', 'Desligado']];
const PROVS_TTS_FALLBACK = [
  ['navegador', 'Voz do navegador'],
  ['elevenlabs', 'ElevenLabs'],
  ['openai', 'OpenAI (TTS)'],
  ['gemini', 'Google Gemini (TTS)'],
];
const VELS_VOZ = [['0.75', '0,75×'], ['1', '1×'], ['1.25', '1,25×'], ['1.5', '1,5×'], ['2', '2×']];

let vozMultiP;

export class PainelDitado {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.rec = new Recurso((s) => ler(`${C}/voz`, s).then((x) => x.dados), { aoMudar });
    this.mic = null;
    this.rascunho = null;
    this.etagRascunho = '';
    this.segStt = null;
    this.segTts = null;
    this.montarVozMulti = null;
    this.esperandoVozMulti = false;
    this.vozMultiEstado = null;
  }

  zerar() {
    this.rec.zerar();
    this.pararMic();
    this.rascunho = null;
    this.etagRascunho = '';
    this.segStt = null;
    this.segTts = null;
    this.vozMultiEstado = null;
    if (this._segSttMap) this._segSttMap.clear();
    if (this._segTtsMap) this._segTtsMap.clear();
  }

  render() {
    if (vozMultiP === undefined) {
      vozMultiP = import('./n4t-config-voz.js')
        .then((m) => (m && typeof m.montarPainelVozMulti === 'function' ? m.montarPainelVozMulti : null))
        .catch(() => null);
    }
    if (!this.montarVozMulti && !this.esperandoVozMulti) {
      this.esperandoVozMulti = true;
      vozMultiP.then((fn) => { if (fn) { this.montarVozMulti = fn; this.aoMudar(); } });
    }
    this.rec.carregar();
    return this.rec.render((d) => {
      if (this.montarVozMulti) {
        try {
          const multi = this.montarVozMulti(this, d);
          if (multi) return multi;
        } catch {
          this.montarVozMulti = null;
        }
      }
      const etag = txt(d.etag, 'vz1');
      const sttSrv = obj(d.stt);
      const ttsSrv = obj(d.tts);
      if (!this.rascunho || this.etagRascunho !== etag) {
        this.etagRascunho = etag;
        this.rascunho = {
          stt: {
            modo: txt(sttSrv.modo, 'auto'),
            provedor: txt(sttSrv.provedor, 'local'),
            modelo: txt(sttSrv.modelo),
            remover_chave: false,
          },
          tts: {
            modo: txt(ttsSrv.modo, 'navegador'),
            provedor: txt(ttsSrv.provedor, 'navegador'),
            modelo: txt(ttsSrv.modelo),
            voz: txt(ttsSrv.voz),
            velocidade: String(Number(ttsSrv.velocidade) || 1),
            remover_chave: false,
          },
          idioma: txt(d.idioma, 'pt-BR'),
          pontuacao: d.pontuacao !== false,
          vocabulario: d.vocabulario !== false,
          atalho: txt(d.atalho, 'Alt+D'),
          auto_ler_respostas: !!d.auto_ler_respostas,
        };
      }
      const cfg = this.rascunho;
      const provSttOpts = lista(d.provedores_stt).length
        ? lista(d.provedores_stt).map((p) => [txt(p.id), txt(p.nome, p.id)])
        : PROVS_STT_FALLBACK;
      const provTtsOpts = lista(d.provedores_tts).length
        ? lista(d.provedores_tts).map((p) => [txt(p.id), txt(p.nome, p.id)])
        : PROVS_TTS_FALLBACK;
      const metaStt = lista(d.provedores_stt).find((p) => txt(p.id) === cfg.stt.provedor) || {};
      const metaTts = lista(d.provedores_tts).find((p) => txt(p.id) === cfg.tts.provedor) || {};
      const precisaChaveStt = cfg.stt.provedor !== 'local';
      const precisaChaveTts = cfg.tts.modo === 'api' && cfg.tts.provedor !== 'navegador';

      const selProvStt = seletor('Provedor de transcrição', provSttOpts, cfg.stt.provedor, { 'data-stt-provedor': cfg.stt.provedor });
      selProvStt.addEventListener('change', () => {
        cfg.stt.provedor = selProvStt.value;
        if (cfg.stt.provedor !== 'local' && cfg.stt.modo === 'local') cfg.stt.modo = 'api';
        if (cfg.stt.provedor === 'local') cfg.stt.modo = 'local';
        this.aoMudar();
      });
      const modStt = h('input.campo.mono', { type: 'text', value: cfg.stt.modelo, maxlength: '120', placeholder: txt(metaStt.modelo_padrao, 'padrão do provedor'), autocomplete: 'off', 'aria-label': 'Modelo de transcrição' });
      modStt.addEventListener('change', () => { cfg.stt.modelo = modStt.value.trim(); });
      if (!this.segStt) this.segStt = campoSegredo('Chave de API (transcrição)');

      const selProvTts = seletor('Provedor de voz (saída)', provTtsOpts, cfg.tts.provedor, { 'data-tts-provedor': cfg.tts.provedor });
      selProvTts.addEventListener('change', () => {
        cfg.tts.provedor = selProvTts.value;
        if (cfg.tts.provedor === 'navegador') cfg.tts.modo = 'navegador';
        else if (cfg.tts.modo === 'navegador') cfg.tts.modo = 'api';
        this.aoMudar();
      });
      const modTts = h('input.campo.mono', { type: 'text', value: cfg.tts.modelo, maxlength: '120', placeholder: txt(metaTts.modelo_padrao, 'padrão'), autocomplete: 'off', 'aria-label': 'Modelo de voz' });
      modTts.addEventListener('change', () => { cfg.tts.modelo = modTts.value.trim(); });
      const idVoz = h('input.campo.mono', { type: 'text', value: cfg.tts.voz, maxlength: '120', placeholder: txt(metaTts.voz_padrao, 'ID ou nome da voz'), autocomplete: 'off', 'aria-label': 'Voz / voice_id' });
      idVoz.addEventListener('change', () => { cfg.tts.voz = idVoz.value.trim(); });
      const selVel = seletor('Velocidade da leitura', VELS_VOZ, cfg.tts.velocidade);
      selVel.addEventListener('change', () => { cfg.tts.velocidade = selVel.value; });
      if (!this.segTts) this.segTts = campoSegredo('Chave de API (leitura)');

      const selIdioma = seletor('Idioma principal', [['pt-BR', 'Português (Brasil)'], ['en-US', 'Inglês (EUA)'], ['es-ES', 'Espanhol']], cfg.idioma);
      selIdioma.addEventListener('change', () => { cfg.idioma = selIdioma.value; });
      const atalho = h('input.campo.mono', { type: 'text', value: cfg.atalho, maxlength: '24', autocomplete: 'off', 'aria-label': 'Atalho de teclado' });
      atalho.addEventListener('change', () => { cfg.atalho = atalho.value.trim(); });

      const canvas = h('canvas.n4t-medidor', { width: '280', height: '24', role: 'img', 'aria-label': 'Nível do microfone' });
      const btMic = botao('Testar microfone', { classe: 'pequeno', icone: iconeSeguro('microfone'), 'data-acao': 'testar-mic' }, () => (this.mic ? this.pararMic(btMic) : this.testarMic(canvas, btMic)));
      const btTestarVoz = botao('Testar voz', { classe: 'pequeno', icone: iconeSeguro('altoFalante'), 'data-acao': 'testar-voz' }, async () => {
        try {
          const m = await import('./n3a-narrador.js');
          await m.ouvirTexto('Voz do CorpPane configurada e pronta para uso.', { velocidade: Number(cfg.tts.velocidade) || 1, voz: cfg.tts.voz });
        } catch (e) { avisar(textoErro(e), true); }
      });

      const chaveSttBloco = precisaChaveStt ? h('div.cfg-sub',
        sttSrv.chave_configurada && !cfg.stt.remover_chave
          ? h('p.apoio', 'Chave guardada: ', h('span.mono', txt(sttSrv.chave_sufixo, '••••')), ' ',
            botao('Remover chave', { classe: 'fantasma pequeno', 'data-acao': 'remover-chave-stt' }, () => { cfg.stt.remover_chave = true; this.aoMudar(); }))
          : h('p.apoio', cfg.stt.remover_chave ? 'A chave será removida ao salvar.' : 'Nenhuma chave configurada para transcrição via API.'),
        this.segStt.el) : h('p.apoio', sttSrv.modelo_local_disponivel ? 'Modelo local disponível no servidor.' : 'Motor local desligado; selecione uma API (AssemblyAI, ElevenLabs, OpenAI, Groq, Deepgram ou Gemini) para transcrever.');

      const chaveTtsBloco = precisaChaveTts ? h('div.cfg-sub',
        ttsSrv.chave_configurada && !cfg.tts.remover_chave
          ? h('p.apoio',
            ttsSrv.chave_herdada_stt ? 'Chave herdada do STT: ' : 'Chave guardada: ',
            h('span.mono', txt(ttsSrv.chave_sufixo, '••••')), ' ',
            !ttsSrv.chave_herdada_stt && cfg.tts.provedor === cfg.stt.provedor ? '(pode reaproveitar a mesma chave da transcrição) ' : '',
            botao(ttsSrv.chave_herdada_stt ? 'Desligar herança' : 'Remover chave', { classe: 'fantasma pequeno', 'data-acao': 'remover-chave-tts' }, () => { cfg.tts.remover_chave = true; this.aoMudar(); }))
          : h('p.apoio', cfg.tts.remover_chave
            ? (ttsSrv.chave_herdada_stt ? 'A herança da chave STT será desligada ao salvar.' : 'A chave será removida ao salvar.')
            : (cfg.tts.provedor === cfg.stt.provedor && sttSrv.chave_configurada ? 'Se deixar vazio, usa a chave do mesmo provedor configurada acima.' : 'Informe a chave do provedor de voz.')),
        this.segTts.el) : null;

      const barraDitado = criarBarraSalvar({
        rotuloSalvar: 'Salvar',
        dataAcao: 'salvar-ditado',
        aoSalvar: async () => {
          const kStt = this.segStt ? this.segStt.lerEZerar() : '';
          const kTts = this.segTts ? this.segTts.lerEZerar() : '';
          const corpo = {
            stt: {
              modo: cfg.stt.modo,
              provedor: cfg.stt.provedor,
              modelo: cfg.stt.modelo,
              ...(kStt ? { nova_chave: kStt } : {}),
              ...(cfg.stt.remover_chave ? { remover_chave: true } : {}),
            },
            tts: {
              modo: cfg.tts.modo,
              provedor: cfg.tts.provedor,
              modelo: cfg.tts.modelo,
              voz: cfg.tts.voz,
              velocidade: Number(cfg.tts.velocidade) || 1,
              ...(kTts ? { nova_chave: kTts } : {}),
              ...(cfg.tts.remover_chave ? { remover_chave: true } : {}),
            },
            idioma: cfg.idioma,
            pontuacao: cfg.pontuacao,
            vocabulario: cfg.vocabulario,
            atalho: cfg.atalho,
            auto_ler_respostas: cfg.auto_ler_respostas,
            etag_base: etag,
          };
          try {
            const r = await mudar('PUT', `${C}/voz`, corpo);
            const res = r && r.dados ? r.dados : null;
            import('./n3a-narrador.js').then((m) => m.invalCacheVoz && m.invalCacheVoz(res)).catch(() => {});
            barraDitado.marcarSalvo();
            avisar('Configurações de voz salvas.');
            this.rascunho = null;
            this.rec.carregar(true);
          } catch (e) { avisar(textoErro(e), true); }
        },
        aoDescartar: () => { this.rascunho = null; this.rec.carregar(true); },
      });

      return [
        cabSecao('Voz', 'Entrada por áudio (microfone ou arquivo) e leitura em voz alta das respostas.'),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Transcrição (áudio para texto)' },
          h('h2', 'Transcrição (falar e enviar áudio)'),
          segmentos('Modo de transcrição', MODOS_STT, cfg.stt.modo, (v) => { cfg.stt.modo = v; this.aoMudar(); }, 'stt-modo'),
          h('label.rotulo', 'Provedor', selProvStt),
          precisaChaveStt ? h('label.rotulo', 'Modelo (opcional)', modStt) : null,
          chaveSttBloco),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Leitura em voz alta (texto para áudio)' },
          h('h2', 'Leitura em voz alta (ouvir textos)'),
          segmentos('Modo de leitura', MODOS_TTS, cfg.tts.modo, (v) => { cfg.tts.modo = v; this.aoMudar(); }, 'tts-modo'),
          cfg.tts.modo !== 'desligado' ? h('label.rotulo', 'Provedor de voz', selProvTts) : null,
          cfg.tts.modo === 'api' ? [
            h('label.rotulo', 'Modelo', modTts),
            h('label.rotulo', 'Voz (voice_id ou nome)', idVoz),
            chaveTtsBloco,
          ] : null,
          cfg.tts.modo !== 'desligado' ? [
            h('label.rotulo', 'Velocidade', selVel),
            h('div.acoes', btTestarVoz),
          ] : null),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Ajustes de voz' },
          h('label.rotulo', 'Idioma principal', selIdioma),
          h('div.n4t-linha', h('span', 'Pontuação automática'), interruptor('Pontuação automática', cfg.pontuacao, (v) => { cfg.pontuacao = v; barraDitado.marcarSujo(true); }, { id: 'pontuacao' })),
          h('div.n4t-linha', h('span', 'Aprender nomes dos projetos e do time'), interruptor('Vocabulário', cfg.vocabulario, (v) => { cfg.vocabulario = v; barraDitado.marcarSujo(true); }, { id: 'vocabulario' })),
          h('div.n4t-linha', h('span', 'Ler respostas novas automaticamente'), interruptor('Auto-ler respostas', cfg.auto_ler_respostas, (v) => { cfg.auto_ler_respostas = v; barraDitado.marcarSujo(true); }, { id: 'auto-ler' })),
          h('label.rotulo', 'Atalho para falar', atalho)),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Microfone' },
          h('h2', 'Microfone'),
          h('p.apoio', 'O teste fica só neste navegador e ajuda a conferir o nível de entrada.'),
          canvas, h('div.acoes', btMic)),
        barraDitado.el,
      ];
    });
  }

  async testarMic(canvas, bt) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { avisar('Este navegador não dá acesso ao microfone.', true); return; }
    try {
      const fluxo = await navigator.mediaDevices.getUserMedia({ audio: true });
      const AC = globalThis.AudioContext || globalThis.webkitAudioContext;
      const ctx = new AC();
      const an = ctx.createAnalyser();
      an.fftSize = 256;
      ctx.createMediaStreamSource(fluxo).connect(an);
      const buf = new Uint8Array(an.frequencyBinCount);
      const g = canvas.getContext('2d');
      const cor = getComputedStyle(canvas).color || '#888';
      const fim = Date.now() + 15000;
      this.mic = { fluxo, ctx, raf: 0 };
      if (bt) bt.lastChild.textContent = 'Parar teste';
      const passo = () => {
        if (!this.mic) return;
        an.getByteTimeDomainData(buf);
        let pico = 0;
        for (const v of buf) pico = Math.max(pico, Math.abs(v - 128));
        g.clearRect(0, 0, canvas.width, canvas.height);
        g.fillStyle = cor;
        g.fillRect(0, 0, Math.round((pico / 128) * canvas.width), canvas.height);
        canvas.setAttribute('aria-valuenow', String(Math.round((pico / 128) * 100)));
        if (Date.now() > fim) { this.pararMic(bt); return; }
        this.mic.raf = requestAnimationFrame(passo);
      };
      passo();
    } catch (e) {
      avisar(e && e.name === 'NotAllowedError' ? 'Microfone bloqueado no navegador.' : 'Não deu para abrir o microfone.', true);
    }
  }

  pararMic(bt) {
    if (!this.mic) return;
    cancelAnimationFrame(this.mic.raf);
    for (const t of this.mic.fluxo.getTracks()) t.stop();
    this.mic.ctx.close().catch(() => {});
    this.mic = null;
    if (bt && bt.lastChild) bt.lastChild.textContent = 'Testar microfone';
  }
}

export const PainelVoz = PainelDitado;
export const podeVerConfigAgentes = () => !!estado.eu && !ehSoApps();

/** Fluxo enxuto de ativação obrigatória de 2FA sem disparar GETs bloqueados por `dois_fatores_pendente`. */
export function montarFluxo2faObrigatorio(caixa, { aoConcluir, aoSair, icone: iconeUrl, produto } = {}) {
  carregarCssN4();
  const painel = new PainelContaExtra({ aoMudar: () => {} });
  painel.rec = { carregar() {}, zerar() {}, render: () => null };
  const mostrarCodigosOrig = painel.mostrarCodigos.bind(painel);
  painel.mostrarCodigos = (codigos) => mostrarCodigosOrig(codigos, aoConcluir);
  const acoes = h('div.acoes',
    botao('Ativar 2FA agora', { classe: 'primario', 'data-acao': 'ativar-2fa-obrigatorio' }, () => painel.ativar2fa()),
    aoSair ? botao('Sair', { classe: 'fantasma', 'data-acao': 'sair-2fa-obrigatorio' }, aoSair) : null,
  );
  if (caixa) {
    limpar(caixa, h('section.cartao.acesso-caixa', { 'aria-labelledby': 'tit-2fa', 'data-2fa-obrigatorio': '1' },
      iconeUrl ? h('span.marca', h('img.marca-simbolo', { src: iconeUrl, alt: '', width: '30', height: '30' }), h('span.marca-nome', txt(produto, 'CorpPane'))) : null,
      h('h1', { id: 'tit-2fa' }, 'Verificação em dois passos obrigatória'),
      h('div.alerta', { role: 'status', 'data-banner': '2fa-obrigatorio' }, 'Sua conta exige ativar 2FA (autenticador TOTP) antes de acessar o painel.'),
      acoes,
    ));
  }
  return { ativar: () => painel.ativar2fa(), acoes };
}
