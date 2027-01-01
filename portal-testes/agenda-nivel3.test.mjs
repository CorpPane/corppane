// Testes de unidade, contrato e fluxos UI de Nível 3 (Passkey) na aba Agenda (Frente I ·):
//  - Lista unificada C6 (GET /api/v1/agenda/scripts + GET /api/v1/agenda/rotinas), filtros e M-73;
//  - Aprovação N3 de script e de rotina com gate_cmd (acao_codigo, alvo, headers, corpo exatos);
//  - Edição de chaves_refs via PATCH /api/v1/agenda/scripts/{id} com etag_base + N3;
//  - Virada em lote via POST /api/v1/agenda/dono-lote (antigo→novo, novo→antigo, pausado);
//  - Erros legíveis 403/409 (incl. auth.passkey_ausente orientando Conta → Passkeys).
// DOM falso (zero innerHTML / element.style) + n4t-desafio.js real + mock WebAuthn.

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { conferirEsquema } from './n4t-mundo.mjs';
import { conferirResposta as respostaNoEsquema } from './n3a-contrato.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 14) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const clicar = (el) => {
  assert.ok(el, 'elemento para clicar deve existir');
  el.dispatch('click');
};

const HASH_SCRIPT_A = 'a'.repeat(64);
const HASH_SCRIPT_B = 'b'.repeat(64);
const HASH_ROTINA_GATE = 'c'.repeat(64);
const HASH_NOVO_APOS_EDIT = 'd'.repeat(64);

function encB64u(texto) {
  return Buffer.from(texto, 'utf8').toString('base64url');
}

function bytesDe(texto) {
  return new Uint8Array(Buffer.from(texto, 'utf8'));
}

/** Mesmo JSON canônico recursivo de `crates/servico/src/agentes_contas.rs::json_canonico`. */
function jsonCanonico(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jsonCanonico).join(',')}]`;
  const chaves = Object.keys(v).sort();
  return `{${chaves.map((k) => `${JSON.stringify(k)}:${jsonCanonico(v[k])}`).join(',')}}`;
}

function resumoCanonicoN3(acao, alvo) {
  return jsonCanonico({ acao, alvo });
}

function erroS44(status, codigo, mensagem, detalhes) {
  const erro = { codigo, mensagem, pode_repetir: false };
  if (detalhes) erro.detalhes = detalhes;
  return { status, json: { ok: false, erro } };
}

function definirNavigatorCredentials(valor) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value: valor,
  });
  return () => {
    if (desc) Object.defineProperty(globalThis, 'navigator', desc);
    else delete globalThis.navigator;
  };
}

function mockPasskeyOk() {
  let chamadas = 0;
  const restaurar = definirNavigatorCredentials({
    credentials: {
      get: async ({ publicKey }) => {
        chamadas += 1;
        assert.ok(publicKey && publicKey.challenge instanceof Uint8Array, 'challenge Uint8Array');
        assert.equal(publicKey.userVerification, 'required', 'UV required em Nível 3');
        const ch = Buffer.from(publicKey.challenge).toString('base64url');
        return {
          id: encB64u('cred-admin-1'),
          rawId: bytesDe('cred-admin-1').buffer,
          response: {
            clientDataJSON: bytesDe(JSON.stringify({ type: 'webauthn.get', challenge: ch, origin: 'http://localhost' })).buffer,
            authenticatorData: bytesDe('authdata-uv-1').buffer,
            signature: bytesDe('sig-valid-1').buffer,
          },
        };
      },
    },
  });
  return { restaurar, get chamadas() { return chamadas; } };
}

/**
 * Simulador fiel ao contrato de `crates/servico/src/c6_agenda.rs` + `c3_pessoas.rs`:
 * valida X-Nucleo-Acao: 1, Idempotency-Key, campos desconhecidos (deny_unknown_fields),
 * hash_exec_sha256, etag_base e casamento exato do resumo canônico do desafio Nível 3.
 */
class MundoAgendaC6 {
  constructor() {
    this.temPasskey = true;
    this.agendadorLigado = true;
    this.proximoErroAprovar = null;
    this.proximoErroEditar = null;
    this.proximoErroDonoLote = null;
    this.proximoErroDesafio = null;
    this.proximoErroRodar = null;
    this.atrasoRodar = null;
    this.enfileirarProximoRodar = false;
    this.seqExec = 0;
    this.erroScripts = null;
    this.erroRotinas = null;
    this.erroPasskeys = null;
    this.atrasoDesafio = null;
    this.seqDesafio = 0;
    this.desafios = new Map();
    this.chamadas = [];
    this.scripts = [
      {
        id: 'script-so-actions-cota',
        tipo: 'script',
        pessoa: 'leo',
        area_id: 'trabalho',
        slug: 'so-actions-cota',
        nome: 'so-actions-cota',
        descricao: 'Confere cota do GitHub Actions',
        dono_motor: 'antigo',
        ligada: true,
        suspensa_por: 'nenhum',
        cron_expr: '0 8 * * *',
        fuso: 'UTC',
        etag: 'etag-actions-1',
        proxima_em: null,
        falhas_seguidas: 0,
        ultima_execucao: null,
        script: {
          modo_exec: 'shell',
          executavel: '',
          args: [],
          comando_shell: 'node scripts/actions-cota.mjs',
          cwd_rel: 'scripts',
          env_nao_secreto: { LANG: 'C.UTF-8' },
          chaves_refs: [],
          codigo_vazia: null,
          estado_aprovacao: 'pendente_n3',
          hash_exec_sha256: HASH_SCRIPT_A,
          aprovado_por: null,
          aprovado_em: null,
          atualizado_em: 1796900000,
        },
      },
      {
        id: 'script-backup-diario',
        tipo: 'script',
        pessoa: 'leo',
        area_id: 'trabalho',
        slug: 'backup-diario',
        nome: 'Backup diário',
        descricao: '',
        dono_motor: 'antigo',
        ligada: true,
        suspensa_por: 'nenhum',
        cron_expr: '30 3 * * *',
        fuso: 'UTC',
        etag: 'etag-backup-1',
        proxima_em: null,
        falhas_seguidas: 0,
        ultima_execucao: null,
        script: {
          modo_exec: 'argv',
          executavel: '/usr/bin/env',
          args: ['node', 'scripts/backup.mjs'],
          comando_shell: '',
          cwd_rel: 'scripts',
          env_nao_secreto: {},
          chaves_refs: ['BACKUP_KEY'],
          codigo_vazia: 10,
          estado_aprovacao: 'aprovado',
          hash_exec_sha256: HASH_SCRIPT_B,
          aprovado_por: 'leo',
          aprovado_em: 1796800000,
          atualizado_em: 1796800000,
        },
      },
    ];
    this.rotinas = [
      {
        id: 'rotina-vigia-gate',
        tipo: 'rotina_agente',
        pessoa: 'leo',
        area_id: 'trabalho',
        slug: 'vigia-gate',
        nome: 'Vigia com gate',
        descricao: '',
        dono_motor: 'antigo',
        ligada: true,
        suspensa_por: 'nenhum',
        cron_expr: '*/15 * * * *',
        fuso: 'UTC',
        etag: 'etag-rot-1',
        proxima_em: null,
        falhas_seguidas: 0,
        ultima_execucao: null,
        script: {
          modo_exec: 'shell',
          executavel: '',
          args: [],
          comando_shell: 'node scripts/gate-vigia.mjs',
          cwd_rel: 'scripts',
          env_nao_secreto: {},
          chaves_refs: [],
          codigo_vazia: 1,
          estado_aprovacao: 'pendente_n3',
          hash_exec_sha256: HASH_ROTINA_GATE,
          aprovado_por: null,
          aprovado_em: null,
          atualizado_em: 1796900000,
        },
      },
      {
        id: 'rotina-pura-sem-gate',
        tipo: 'rotina_agente',
        pessoa: 'leo',
        area_id: 'trabalho',
        slug: 'resumo-manha',
        nome: 'Resumo da manhã',
        descricao: '',
        dono_motor: 'antigo',
        ligada: true,
        suspensa_por: 'nenhum',
        cron_expr: '0 9 * * 1-5',
        fuso: 'UTC',
        etag: 'etag-rot-2',
        proxima_em: null,
        falhas_seguidas: 0,
        ultima_execucao: null,
        script: null,
      },
    ];
  }

  _exigirCabecalhosMutacao(cab) {
    const lerCab = (nome) => {
      for (const [k, v] of Object.entries(cab || {})) {
        if (k.toLowerCase() === nome.toLowerCase()) return String(v);
      }
      return '';
    };
    if (lerCab('X-Nucleo-Acao') !== '1') {
      return erroS44(403, 'acesso.acao_obrigatoria', 'Cabeçalho X-Nucleo-Acao: 1 obrigatório.');
    }
    const idem = lerCab('Idempotency-Key');
    if (!idem || idem.length < 16) {
      return erroS44(400, 'contrato.campo_invalido', 'Idempotency-Key obrigatória nesta rota.');
    }
    return null;
  }

  _consumirN3(desafioId, acaoEsperada, alvoEsperado) {
    if (!desafioId) {
      return erroS44(403, 'auth.nivel3_obrigatorio', 'Esta ação exige confirmação Nível 3.', { acao: acaoEsperada, tipo: 'admin_nivel3' });
    }
    const d = this.desafios.get(desafioId);
    if (!d || !d.confirmado || d.usado) {
      return erroS44(403, 'auth.desafio_expirado', 'A confirmação não existe, venceu ou já foi usada.');
    }
    d.usado = true;
    const resumoEsperado = resumoCanonicoN3(acaoEsperada, alvoEsperado);
    if (d.acao_codigo !== acaoEsperada || d.resumo_canonico !== resumoEsperado) {
      return erroS44(403, 'auth.desafio_acao_divergente', `Alvo divergente: esperado ${resumoEsperado}, recebido ${d.resumo_canonico}`);
    }
    return null;
  }

  responder({ metodo, caminho, busca, corpo, cab }) {
    this.chamadas.push({ metodo, caminho, busca, corpo, cab });

    // Legado vazio (para deixar o foco na seção C6).
    if (metodo === 'GET' && caminho === '/api/orq/rotinas-so') {
      return { status: 200, json: { ok: true, rotinas: [] } };
    }

    // Leituras C6
    if (metodo === 'GET' && caminho === '/api/v1/config/conta/passkeys') {
      if (this.erroPasskeys) return this.erroPasskeys;
      return { status: 200, json: { ok: true, passkeys: this.temPasskey ? [{ id: 'pk-1', apelido: 'Touch ID' }] : [] } };
    }
    if (metodo === 'GET' && caminho === '/api/v1/agenda/scripts') {
      if (this.erroScripts) return this.erroScripts;
      return { status: 200, json: { ok: true, scripts: structuredClone(this.scripts) } };
    }
    if (metodo === 'GET' && caminho === '/api/v1/agenda/rotinas') {
      if (this.erroRotinas) return this.erroRotinas;
      return { status: 200, json: { ok: true, rotinas: structuredClone(this.rotinas) } };
    }

    // Desafios Nível 3 (C3-12.1)
    if (metodo === 'POST' && caminho === '/api/v1/auth/nivel3/desafios') {
      if (this.proximoErroDesafio) {
        const e = this.proximoErroDesafio;
        this.proximoErroDesafio = null;
        return e;
      }
      const id = `des_n3_${String(++this.seqDesafio).padStart(4, '0')}`;
      const resumo = resumoCanonicoN3(corpo.acao_codigo, corpo.alvo || {});
      const expira_em = Math.floor(Date.now() / 1000) + 120;
      const d = {
        desafio_id: id,
        tipo: 'admin_nivel3',
        acao_codigo: corpo.acao_codigo,
        alvo: structuredClone(corpo.alvo || {}),
        resumo_canonico: resumo,
        expira_em,
        confirmado: false,
        usado: false,
      };
      this.desafios.set(id, d);
      return { status: 201, json: { ok: true, desafio_id: id, tipo: 'admin_nivel3', acao_codigo: d.acao_codigo, resumo_canonico: resumo, expira_em } };
    }

    const mGetDes = /^\/api\/v1\/auth\/nivel3\/desafios\/([^/]+)$/.exec(caminho);
    if (metodo === 'GET' && mGetDes) {
      const d = this.desafios.get(decodeURIComponent(mGetDes[1]));
      if (!d) return erroS44(404, 'recurso.nao_encontrado', 'Desafio não encontrado.');
      return {
        status: 200,
        json: {
          ok: true,
          desafio_id: d.desafio_id,
          resumo_canonico: d.resumo_canonico,
          expira_em: d.expira_em,
          metodos_aceitos: ['passkey'],
        },
      };
    }

    const mConfDes = /^\/api\/v1\/auth\/nivel3\/desafios\/([^/]+)\/confirmar$/.exec(caminho);
    if (metodo === 'POST' && mConfDes) {
      const d = this.desafios.get(decodeURIComponent(mConfDes[1]));
      if (!d) return erroS44(404, 'recurso.nao_encontrado', 'Desafio não encontrado.');
      if (!this.temPasskey) {
        return erroS44(409, 'auth.passkey_ausente', 'Nenhuma Passkey cadastrada nesta conta.');
      }
      if (corpo.metodo === 'passkey' && !corpo.resposta_webauthn) {
        return {
          status: 200,
          json: {
            ok: true,
            etapa: 'webauthn',
            desafio_id: d.desafio_id,
            opcoes_webauthn: {
              challenge: encB64u(`ch-${d.desafio_id}`),
              rpId: 'localhost',
              userVerification: 'required',
              allowCredentialIds: [encB64u('cred-admin-1')],
              timeoutMs: 120000,
            },
            expira_em: d.expira_em,
          },
        };
      }
      if (corpo.metodo === 'passkey' && corpo.resposta_webauthn) {
        d.confirmado = true;
        return { status: 200, json: { ok: true, confirmado: true, desafio_id: d.desafio_id } };
      }
      return erroS44(400, 'contrato.campo_invalido', 'Método inválido.');
    }

    // POST /api/v1/agenda/{scripts|rotinas}/{id}/aprovar
    const mAprovar = /^\/api\/v1\/agenda\/(scripts|rotinas)\/([^/]+)\/aprovar$/.exec(caminho);
    if (metodo === 'POST' && mAprovar) {
      const errCab = this._exigirCabecalhosMutacao(cab);
      if (errCab) return errCab;
      if (this.proximoErroAprovar) {
        const e = this.proximoErroAprovar;
        this.proximoErroAprovar = null;
        return e;
      }
      const chaves = Object.keys(corpo || {});
      for (const k of chaves) {
        if (k !== 'hash_exec_sha256' && k !== 'desafio_id') {
          return erroS44(400, 'pedido.invalido', `Campo desconhecido: ${k}`);
        }
      }
      const ehScript = mAprovar[1] === 'scripts';
      const id = decodeURIComponent(mAprovar[2]);
      const lista = ehScript ? this.scripts : this.rotinas;
      const item = lista.find((x) => x.id === id);
      if (!item || !item.script) return erroS44(404, 'script.nao_encontrado', 'Script não encontrado.');
      const hash = String(corpo.hash_exec_sha256 || '').trim().toLowerCase();
      if (hash !== item.script.hash_exec_sha256) {
        return erroS44(409, 'script.hash_divergente', 'O script mudou depois da confirmação; confira e confirme de novo.');
      }
      const errN3 = this._consumirN3(
        corpo.desafio_id,
        ehScript ? 'agenda.script.aprovar' : 'agenda.rotina.aprovar',
        { item_id: item.id, hash_exec_sha256: hash },
      );
      if (errN3) return errN3;
      item.script.estado_aprovacao = 'aprovado';
      item.script.aprovado_por = 'leo';
      item.script.aprovado_em = Math.floor(Date.now() / 1000);
      return { status: 200, json: { ok: true, id: item.id, script: structuredClone(item.script) } };
    }

    // POST /api/v1/agenda/{rotinas,scripts}/{id}/rodar: disparo manual A6 sem N3, com Idempotency-Key.
    const mRodar = /^\/api\/v1\/agenda\/(rotinas|scripts)\/([^/]+)\/rodar$/.exec(caminho);
    if (metodo === 'POST' && mRodar) {
      const errCab = this._exigirCabecalhosMutacao(cab);
      if (errCab) return errCab;
      if (!this.agendadorLigado) {
        return erroS44(501, 'servidor.nao_ligado', 'Recurso não ligado.', {
          motivo: 'O executor A6 está desligado em [cadernos.c6_agenda] (agendador_ligado = false).',
        });
      }
      if (this.proximoErroRodar) {
        const e = this.proximoErroRodar;
        this.proximoErroRodar = null;
        return e;
      }
      const lista = mRodar[1] === 'scripts' ? this.scripts : this.rotinas;
      const item = lista.find((x) => x.id === decodeURIComponent(mRodar[2]));
      if (!item) return erroS44(404, 'agenda.item_nao_encontrado', 'Item da agenda não encontrado.');
      if (item.no_id) {
        return erroS44(501, 'agenda.execucao_no_nao_suportada', 'Item de nó remoto.');
      }
      if (item.dono_motor !== 'novo') {
        return erroS44(409, 'agenda.dono_motor_nao_novo', 'Item não pertence ao novo motor de agendamento.');
      }
      if (!item.ligada || (item.suspensa_por && item.suspensa_por !== 'nenhum' && item.suspensa_por !== 'freio')) {
        return erroS44(409, 'agenda.item_suspenso_ou_desligado', 'Item desligado ou suspenso.');
      }
      if (item.script && item.script.estado_aprovacao !== 'aprovado') {
        item.ligada = false;
        item.suspensa_por = 'manual';
        return erroS44(409, 'script.sem_aprovacao', 'Script sem aprovação.');
      }
      if (this.enfileirarProximoRodar) {
        this.enfileirarProximoRodar = false;
        return { status: 202, json: { ok: true, enfileirado: true, chave_disparo: `manual:fila-${++this.seqExec}`, substituiu_anterior: false } };
      }
      const execId = `agexec_manual_${++this.seqExec}`;
      const agoraS = Math.floor(Date.now() / 1000);
      item.ultima_execucao = {
        id: execId,
        estado: 'ok',
        origem_disparo: 'manual',
        inicio_em: agoraS,
        fim_em: agoraS,
      };
      return { status: 202, json: { ok: true, execucao_id: execId, fencing_token: this.seqExec } };
    }

    // POST /api/v1/agenda/{rotinas,scripts}/{id}/pausar|ligar: sem N3, etag por ?etag_base.
    const mPausar = /^\/api\/v1\/agenda\/(rotinas|scripts)\/([^/]+)\/(pausar|ligar)$/.exec(caminho);
    if (metodo === 'POST' && mPausar) {
      const errCab = this._exigirCabecalhosMutacao(cab);
      if (errCab) return errCab;
      const lista = mPausar[1] === 'scripts' ? this.scripts : this.rotinas;
      const item = lista.find((x) => x.id === decodeURIComponent(mPausar[2]));
      const acaoPausar = mPausar[3];
      if (!item) return erroS44(404, 'agenda.item_nao_encontrado', 'Item não encontrado.');
      if (busca.get('etag_base') !== item.etag) {
        return erroS44(409, 'agenda.etag_divergente', 'O item mudou.');
      }
      item.ligada = acaoPausar === 'ligar';
      item.suspensa_por = acaoPausar === 'ligar' ? 'nenhum' : 'manual';
      item.etag = `${item.etag}+`;
      return { status: 200, json: { ok: true, id: item.id, slug: item.slug, ligada: item.ligada, suspensa_por: acaoPausar === 'ligar' ? '' : 'manual', falhas_seguidas: 0, proxima_em: null, etag: item.etag, muda: true } };
    }

    // PATCH /api/v1/agenda/scripts/{id}
    const mEditar = /^\/api\/v1\/agenda\/scripts\/([^/]+)$/.exec(caminho);
    if (metodo === 'PATCH' && mEditar) {
      const errCab = this._exigirCabecalhosMutacao(cab);
      if (errCab) return errCab;
      if (this.proximoErroEditar) {
        const e = this.proximoErroEditar;
        this.proximoErroEditar = null;
        return e;
      }
      const permitidos = new Set(['etag_base', 'desafio_id', 'modo_exec', 'executavel', 'args', 'comando_shell', 'cwd_rel', 'env_nao_secreto', 'chaves_refs', 'codigo_vazia']);
      for (const k of Object.keys(corpo || {})) {
        if (!permitidos.has(k)) return erroS44(400, 'pedido.invalido', `Campo desconhecido: ${k}`);
      }
      const id = decodeURIComponent(mEditar[1]);
      const item = this.scripts.find((x) => x.id === id);
      if (!item || !item.script) return erroS44(404, 'agenda.item_nao_encontrado', 'Script não encontrado.');
      const alvo = {
        item_id: item.id,
        etag_base: corpo.etag_base,
        script: {
          modo_exec: corpo.modo_exec,
          executavel: corpo.executavel,
          args: corpo.args,
          comando_shell: corpo.comando_shell,
          cwd_rel: corpo.cwd_rel,
          env_nao_secreto: corpo.env_nao_secreto,
          chaves_refs: corpo.chaves_refs,
          codigo_vazia: corpo.codigo_vazia === undefined ? null : corpo.codigo_vazia,
        },
      };
      const errN3 = this._consumirN3(corpo.desafio_id, 'agenda.script.editar', alvo);
      if (errN3) return errN3;
      if (corpo.etag_base !== item.etag) {
        return erroS44(409, 'agenda.etag_divergente', 'O item mudou desde a leitura; leia de novo antes de mudar.');
      }
      item.script.chaves_refs = [...corpo.chaves_refs];
      item.script.codigo_vazia = corpo.codigo_vazia ?? null;
      item.script.estado_aprovacao = 'pendente_n3';
      item.script.hash_exec_sha256 = HASH_NOVO_APOS_EDIT;
      item.script.aprovado_por = null;
      item.script.aprovado_em = null;
      return { status: 200, json: { ok: true, id: item.id, script: structuredClone(item.script) } };
    }

    // POST /api/v1/agenda/dono-lote
    if (metodo === 'POST' && caminho === '/api/v1/agenda/dono-lote') {
      const errCab = this._exigirCabecalhosMutacao(cab);
      if (errCab) return errCab;
      if (this.proximoErroDonoLote) {
        const e = this.proximoErroDonoLote;
        this.proximoErroDonoLote = null;
        return e;
      }
      const permitidos = new Set(['item_ids', 'de', 'para', 'desafio_id']);
      for (const k of Object.keys(corpo || {})) {
        if (!permitidos.has(k)) return erroS44(400, 'pedido.invalido', `Campo desconhecido: ${k}`);
      }
      if (corpo.para === 'novo' && !this.agendadorLigado) {
        return erroS44(409, 'agenda.agendador_a6_desligado', 'O executor A6 está desligado.');
      }
      const ids = [...new Set(corpo.item_ids || [])].sort();
      const errN3 = this._consumirN3(corpo.desafio_id, 'agenda.dono_lote', { item_ids: ids, de: corpo.de, para: corpo.para });
      if (errN3) return errN3;
      const todos = [...this.scripts, ...this.rotinas];
      const alvos = ids.map((id) => todos.find((x) => x.id === id)).filter(Boolean);
      if (alvos.length !== ids.length) return erroS44(404, 'agenda.item_nao_encontrado', 'Item não encontrado.');
      for (const it of alvos) {
        if (it.dono_motor !== corpo.de) {
          return erroS44(409, 'agenda.dono_motor_divergente', `Item ${it.id} está em ${it.dono_motor}.`);
        }
        if (corpo.para === 'novo' && it.script && it.script.estado_aprovacao !== 'aprovado') {
          return erroS44(409, 'virada.script_sem_aprovacao', `Script ${it.id} precisa estar aprovado (Nível 3).`);
        }
      }
      for (const it of alvos) it.dono_motor = corpo.para;
      return { status: 200, json: { ok: true, trocados: alvos.length, de: corpo.de, para: corpo.para } };
    }

    return erroS44(404, 'recurso.nao_encontrado', `Rota não simulada: ${metodo} ${caminho}`);
  }

  criarFetch() {
    return async (url, opc = {}) => {
      const u = new URL(String(url), 'http://localhost');
      const metodo = (opc.method || 'GET').toUpperCase();
      let corpo = null;
      try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
      if (metodo === 'POST' && u.pathname === '/api/v1/auth/nivel3/desafios' && this.atrasoDesafio) {
        await this.atrasoDesafio();
      }
      if (metodo === 'POST' && /^\/api\/v1\/agenda\/(rotinas|scripts)\/[^/]+\/rodar$/.test(u.pathname) && this.atrasoRodar) {
        await this.atrasoRodar();
      }
      const r = this.responder({ metodo, caminho: u.pathname, busca: u.searchParams, corpo: corpo || {}, cab: opc.headers || {} });
      return new Response(JSON.stringify(r.json), {
        status: r.status,
        headers: { 'content-type': 'application/json' },
      });
    };
  }
}

let desinstalarDom;
let fetchOrig;
let E;
let Api;
let N3;
let OrqAgenda;

before(async () => {
  desinstalarDom = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  Api = await import(js('api.js'));
  N3 = await import(js('lazy/n3b-agenda.js'));
  OrqAgenda = await import(js('lazy/orq-agenda.js'));
});

after(() => {
  globalThis.fetch = fetchOrig;
  desinstalarDom();
});

function prepararDom(papel = 'administrador', somenteLeitura = false) {
  for (const el of [...document.body.children]) el.remove();
  const avisos = document.createElement('div');
  avisos.id = 'avisos';
  document.body.append(avisos);
  E.limparEstado();
  E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel, tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'dono', arquivada: false, somente_leitura: somenteLeitura }];
  return avisos;
}

function capturarNavegacao(fn) {
  const urls = [];
  const origHistory = globalThis.history;
  const origDispatch = globalThis.dispatchEvent;
  const origPop = globalThis.PopStateEvent;
  globalThis.history = { pushState: (_s, _t, u) => urls.push(u), replaceState: () => {} };
  globalThis.PopStateEvent = class PopStateEvent extends Event { constructor(t) { super(t); } };
  globalThis.dispatchEvent = () => true;
  return Promise.resolve().then(() => fn(urls)).finally(() => {
    if (origHistory === undefined) delete globalThis.history; else globalThis.history = origHistory;
    if (origDispatch === undefined) delete globalThis.dispatchEvent; else globalThis.dispatchEvent = origDispatch;
    if (origPop === undefined) delete globalThis.PopStateEvent; else globalThis.PopStateEvent = origPop;
  });
}

describe('Agenda Nível 3 (C6) — helpers puros e aderência ao contrato Rust/OpenAPI', () => {
  test('unificarItensC6 combina scripts e rotinas, prioriza pendente_n3 e diferencia rotina sem gate', () => {
    const mundo = new MundoAgendaC6();
    const lista = N3.unificarItensC6({ scripts: mundo.scripts }, { rotinas: mundo.rotinas });
    assert.equal(lista.length, 4);
    assert.deepEqual(lista.map((x) => x.id), [
      'script-so-actions-cota',
      'rotina-vigia-gate',
      'script-backup-diario',
      'rotina-pura-sem-gate',
    ]);
    assert.equal(lista[0].precisa_aprovacao_n3, true);
    assert.equal(lista[1].precisa_aprovacao_n3, true);
    assert.equal(lista[2].precisa_aprovacao_n3, false);
    assert.equal(lista[3].precisa_aprovacao_n3, false);
    assert.equal(lista[3].script, null);
    assert.deepEqual(N3.contarFiltrosC6(lista), {
      todos: 4,
      script: 2,
      rotina_agente: 2,
      pendente_n3: 2,
      antigo: 4,
      novo: 0,
    });
  });

  test('parsearChavesRefs aceita lista válida, deduplica e recusa nomes inválidos ou protegidos', () => {
    assert.deepEqual(N3.parsearChavesRefs(''), { chaves: [], erro: null });
    assert.deepEqual(N3.parsearChavesRefs('  GH_TOKEN,\nOPENAI_KEY  GH_TOKEN  '), {
      chaves: ['GH_TOKEN', 'OPENAI_KEY'],
      erro: null,
    });
    assert.ok(N3.parsearChavesRefs('gh_token').erro, 'minúscula recusada');
    assert.ok(N3.parsearChavesRefs('GH-TOKEN').erro, 'hífen recusado');
    assert.ok(N3.parsearChavesRefs('PATH').erro, 'variável protegida PATH recusada');
    assert.ok(N3.parsearChavesRefs('LD_PRELOAD').erro, 'prefixo LD_ recusado');
    assert.ok(N3.parsearChavesRefs('NUCLEO_TOKEN').erro, 'prefixo NUCLEO_ recusado');
    assert.ok(N3.parsearChavesRefs('ORQ_RUNTIME').erro, 'ORQ_RUNTIME recusada');
    assert.ok(N3.parsearChavesRefs('GH_TOKEN\u0007').erro, 'caractere de controle recusado');
  });

  test('payloads de aprovar (script e rotina), editar script e dono-lote casam campo a campo com c6_agenda.rs e api-v1.schema.json', () => {
    const mundo = new MundoAgendaC6();
    const [scA, rotGate, scB] = N3.unificarItensC6({ scripts: mundo.scripts }, { rotinas: mundo.rotinas });

    // Aprovar script
    const apSc = N3.montarPayloadAprovarC6(scA);
    assert.equal(apSc.acao_codigo, 'agenda.script.aprovar');
    assert.equal(apSc.rota, '/api/v1/agenda/scripts/script-so-actions-cota/aprovar');
    assert.deepEqual(apSc.alvo, { item_id: 'script-so-actions-cota', hash_exec_sha256: HASH_SCRIPT_A });
    assert.equal(conferirEsquema('POST', '/api/v1/agenda/scripts/script-so-actions-cota/aprovar', { ...apSc.corpoBase, desafio_id: 'des_1' }), null);

    // Aprovar rotina com gate_cmd
    const apRot = N3.montarPayloadAprovarC6(rotGate);
    assert.equal(apRot.acao_codigo, 'agenda.rotina.aprovar');
    assert.equal(apRot.rota, '/api/v1/agenda/rotinas/rotina-vigia-gate/aprovar');
    assert.deepEqual(apRot.alvo, { item_id: 'rotina-vigia-gate', hash_exec_sha256: HASH_ROTINA_GATE });
    assert.equal(conferirEsquema('POST', '/api/v1/agenda/rotinas/rotina-vigia-gate/aprovar', { ...apRot.corpoBase, desafio_id: 'des_2' }), null);

    // Editar script (inclui codigo_vazia: null explicitamente no alvo para bater com serde_json do Rust)
    const edA = N3.montarPayloadEditarScriptC6(scA, ['GH_TOKEN']);
    assert.equal(edA.acao_codigo, 'agenda.script.editar');
    assert.equal(edA.rota, '/api/v1/agenda/scripts/script-so-actions-cota');
    assert.equal('codigo_vazia' in edA.alvo.script, true, 'codigo_vazia explícito no alvo');
    assert.equal(edA.alvo.script.codigo_vazia, null);
    assert.deepEqual(edA.alvo.script.chaves_refs, ['GH_TOKEN']);
    assert.equal(conferirEsquema('PATCH', '/api/v1/agenda/scripts/script-so-actions-cota', { ...edA.corpoBase, desafio_id: 'des_3' }), null);

    // Editar script preservando codigo_vazia inteiro
    const edB = N3.montarPayloadEditarScriptC6(scB, ['BACKUP_KEY', 'GH_TOKEN']);
    assert.equal(edB.alvo.script.codigo_vazia, 10);
    assert.equal(conferirEsquema('PATCH', '/api/v1/agenda/scripts/script-backup-diario', { ...edB.corpoBase, desafio_id: 'des_4' }), null);

    // Dono-lote: ordenação ASCII e deduplicação idênticas a `ids.sort(); ids.dedup()` em c6_agenda.rs
    const dl = N3.montarPayloadDonoLoteC6(['z-item', 'a-item', 'z-item', 'm-item'], 'antigo', 'novo');
    assert.equal(dl.acao_codigo, 'agenda.dono_lote');
    assert.equal(dl.rota, '/api/v1/agenda/dono-lote');
    assert.deepEqual(dl.alvo, { item_ids: ['a-item', 'm-item', 'z-item'], de: 'antigo', para: 'novo' });
    assert.equal(conferirEsquema('POST', '/api/v1/agenda/dono-lote', { ...dl.corpoBase, desafio_id: 'des_5' }), null);

    // Rejeições defensivas
    assert.throws(() => N3.montarPayloadDonoLoteC6([], 'antigo', 'novo'));
    assert.throws(() => N3.montarPayloadDonoLoteC6(['a'], 'antigo', 'antigo'));
    assert.throws(() => N3.montarPayloadAprovarC6({ id: 'x', tipo: 'script', hash_exec_sha256: 'curto' }));
  });

  test('erroNivel3Agenda traduz 403/409 e orienta Conta → Passkeys em auth.passkey_ausente', () => {
    const semPk = N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'auth.passkey_ausente', mensagem: 'Nenhuma Passkey.' }));
    assert.equal(semPk.irPasskeys, true);
    assert.match(semPk.texto, /Conta → Passkeys/);

    const hashDiv = N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'script.hash_divergente', mensagem: 'Hash.' }));
    assert.equal(hashDiv.irPasskeys, false);
    assert.match(hashDiv.texto, /mudou depois da leitura/i);

    const semAprov = N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'virada.script_sem_aprovacao', mensagem: 'Pendente.' }));
    assert.match(semAprov.texto, /aprovação Nível 3/i);

    const a6Desl = N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'agenda.agendador_a6_desligado', mensagem: 'A6.' }));
    assert.match(a6Desl.texto, /agendador_ligado = false/);

    const reqAdmin = N3.erroNivel3Agenda(new Api.ErroApi(403, { codigo: 'auth.nivel3_requer_administrador', mensagem: 'Admin.' }));
    assert.match(reqAdmin.texto, /administrador/i);

    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'agenda.dono_motor_nao_novo', mensagem: 'x' })).texto, /motor novo/i);
    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'agenda.item_suspenso_ou_desligado', mensagem: 'x' })).texto, /desligado ou suspenso/i);
    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'script.sem_aprovacao', mensagem: 'x' })).texto, /Passkey/i);
    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(429, { codigo: 'agenda.max_concorrentes_atingido', mensagem: 'x' })).texto, /simultâneas/i);
    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(501, { codigo: 'agenda.execucao_no_nao_suportada', mensagem: 'x' })).texto, /nó remoto/i);
    assert.match(N3.erroNivel3Agenda(new Api.ErroApi(501, { codigo: 'servidor.nao_ligado', mensagem: 'x', detalhes: { motivo: 'A6 desligado aqui.' } })).texto, /A6 desligado aqui\./);

    assert.equal(N3.normalizarItemC6({ id: 'r1', tipo: 'rotina_agente', dono_motor: 'novo', ligada: true, suspensa_por: 'nenhum' }).suspensa_por, '');
    assert.equal(N3.normalizarItemC6({ id: 'r1', tipo: 'rotina_agente', dono_motor: 'novo', ligada: true, suspensa_por: 'conta_suspensa' }).suspensa_por, 'conta_suspensa');
    assert.equal(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, suspensa_por: '', precisa_aprovacao_n3: false, no_id: '' }), '');
    assert.equal(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, suspensa_por: 'nenhum', precisa_aprovacao_n3: false, no_id: '' }), '');
    assert.equal(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, suspensa_por: 'freio', precisa_aprovacao_n3: false, no_id: '' }), '');
    assert.match(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'antigo', ligada: true, precisa_aprovacao_n3: false }), /motor novo/i);
    assert.match(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: false, precisa_aprovacao_n3: false }), /pausado/i);
    assert.match(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, suspensa_por: 'manual', precisa_aprovacao_n3: false }), /suspenso/i);
    assert.match(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, suspensa_por: 'conta_suspensa', precisa_aprovacao_n3: false }), /conta_suspensa/i);
    assert.match(N3.motivoIndisponivelRodarC6({ id: 'r1', dono_motor: 'novo', ligada: true, no_id: 'pc-1', precisa_aprovacao_n3: false }), /nó remoto/i);
  });
});

describe('Agenda Nível 3 (C6) — fluxos completos de UI com n4t-desafio.js e Passkey', () => {
  beforeEach(() => {
    prepararDom();
  });

  test('lista unificada C6 exibe todos os campos (incl. M-73), filtros e oculta controles N3 de não-admin', async () => {
    const mundo = new MundoAgendaC6();
    mundo.scripts[0].nome = 'so-actions\u202Ecota';
    globalThis.fetch = mundo.criarFetch();

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new OrqAgenda.VistaAgenda(raiz);
    vista.definirSubvista('scripts');
    await assentar();

    // Admin pede ?todas=1&limite=200 em ambas as rotas C6
    const reqSc = mundo.chamadas.find((c) => c.metodo === 'GET' && c.caminho === '/api/v1/agenda/scripts');
    const reqRot = mundo.chamadas.find((c) => c.metodo === 'GET' && c.caminho === '/api/v1/agenda/rotinas');
    assert.equal(reqSc.busca.get('todas'), '1');
    assert.equal(reqRot.busca.get('todas'), '1');

    const sec = raiz.querySelector('[data-secao-c6="1"]');
    assert.ok(sec, 'seção C6 renderizada');
    assert.equal(sec.querySelectorAll('article[data-c6-item-id]').length, 2, 'sub-vista scripts exibe só scripts C6');

    const cardA = sec.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
    assert.ok(cardA.querySelector('.u-oculto'), 'M-73 revela bidi oculto no nome do script');
    assert.ok(cardA.querySelector('[data-m73]'), 'faixa M-73 aparece no cartão com oculto');
    assert.equal(cardA.querySelector('[data-c6-badge="tipo"]').textContent, 'script');
    assert.equal(cardA.querySelector('[data-c6-badge="dono"]').textContent, 'antigo');
    assert.equal(cardA.querySelector('[data-c6-badge="aprovacao"]').textContent, 'pendente_n3');
    assert.match(cardA.textContent, /0 8 \* \* \*/);
    assert.match(cardA.textContent, /chaves: nenhuma/);
    const hashEl = cardA.querySelector('[data-c6-hash]');
    assert.equal(hashEl.getAttribute('title'), HASH_SCRIPT_A, 'tooltip tem hash SHA-256 completo');
    assert.match(hashEl.textContent, /aaaaaaaaaaaa…/);
    assert.equal(cardA.querySelector('[data-c6-hash-completo="script-so-actions-cota"]').textContent, HASH_SCRIPT_A);
    assert.ok(cardA.querySelector('[data-acao="c6-aprovar"]'), 'botão Aprovar (Passkey) em script pendente_n3');
    assert.ok(cardA.querySelector('[data-acao="c6-chaves"]'), 'botão Chaves em script');

    // Filtro Pendentes N3 em scripts
    clicar(sec.querySelector('button[data-valor="pendente_n3"]'));
    assert.equal(raiz.querySelector('[data-secao-c6="1"]').querySelectorAll('article[data-c6-item-id]').length, 1);

    // Sub-vista rotinas exibe as 2 rotinas C6
    vista.definirSubvista('rotinas');
    await assentar();
    const secRot = raiz.querySelector('[data-secao-c6="1"]');
    clicar(secRot.querySelector('button[data-valor="todos"]'));
    const secRotTodos = raiz.querySelector('[data-secao-c6="1"]');
    assert.equal(secRotTodos.querySelectorAll('article[data-c6-item-id]').length, 2, 'sub-vista rotinas exibe só rotinas C6');

    const cardRotGate = secRotTodos.querySelector('article[data-c6-item-id="rotina-vigia-gate"]');
    assert.equal(cardRotGate.querySelector('[data-c6-badge="tipo"]').textContent, 'rotina_agente');
    assert.equal(cardRotGate.querySelector('[data-c6-badge="aprovacao"]').textContent, 'pendente_n3');
    assert.ok(cardRotGate.querySelector('[data-acao="c6-aprovar"]'), 'botão Aprovar (Passkey) em rotina com gate pendente');
    assert.equal(cardRotGate.querySelector('[data-acao="c6-chaves"]'), null, 'botão Chaves só em script');

    const cardPura = secRotTodos.querySelector('article[data-c6-item-id="rotina-pura-sem-gate"]');
    assert.equal(cardPura.querySelector('[data-c6-badge="aprovacao"]').textContent, 'sem gate');
    assert.equal(cardPura.querySelector('[data-acao="c6-aprovar"]'), null, 'rotina sem gate não exibe Aprovar');

    // Filtro Pendentes N3 em rotinas
    clicar(secRotTodos.querySelector('button[data-valor="pendente_n3"]'));
    assert.equal(raiz.querySelector('[data-secao-c6="1"]').querySelectorAll('article[data-c6-item-id]').length, 1);

    // Usuário não-admin não pede todas=1 e não vê ações N3
    prepararDom('usuario');
    const mundoUser = new MundoAgendaC6();
    globalThis.fetch = mundoUser.criarFetch();
    const raizU = document.createElement('section');
    document.body.append(raizU);
    const vistaU = new OrqAgenda.VistaAgenda(raizU);
    vistaU.definirSubvista('rotinas');
    await assentar();
    const reqU = mundoUser.chamadas.find((c) => c.metodo === 'GET' && c.caminho === '/api/v1/agenda/scripts');
    assert.equal(reqU.busca.get('todas'), null, 'não-admin não manda todas=1');
    const secU = raizU.querySelector('[data-secao-c6="1"]');
    assert.equal(secU.querySelectorAll('[data-acao="c6-aprovar"]').length, 0);
    assert.equal(secU.querySelectorAll('[data-acao="c6-chaves"]').length, 0);
    assert.equal(secU.querySelectorAll('[data-acao="c6-dono-lote"]').length, 0);
    assert.equal(secU.querySelectorAll('input[type="checkbox"]').length, 0);
  });

  test('aprovação N3 de script e de rotina com gate envia acao_codigo, alvo, headers e recarrega a lista', async () => {
    const mundo = new MundoAgendaC6();
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('scripts');
      await assentar();

      // 1. Aprovar script
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      const dlgSc = document.querySelector('dialog.n4t-dlg');
      assert.ok(dlgSc, 'diálogo Nível 3 (n4t-desafio.js) abriu para script');
      assert.match(dlgSc.textContent, /agenda\.script\.aprovar/);
      clicar(dlgSc.querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);

      const postSc = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/scripts/script-so-actions-cota/aprovar');
      assert.ok(postSc, 'chamou POST /api/v1/agenda/scripts/{id}/aprovar');
      assert.equal(postSc.cab['X-Nucleo-Acao'], '1');
      assert.ok(postSc.cab['Idempotency-Key']);
      assert.equal(postSc.corpo.hash_exec_sha256, HASH_SCRIPT_A);
      assert.ok(postSc.corpo.desafio_id);
      assert.deepEqual(respostaNoEsquema('POST', '/api/v1/agenda/scripts/{id}/aprovar', 200, { ok: true }), []);

      const cardScDepois = raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
      assert.equal(cardScDepois.querySelector('[data-c6-badge="aprovacao"]').textContent, 'aprovado');
      assert.equal(cardScDepois.querySelector('[data-acao="c6-aprovar"]'), null);

      // 2. Aprovar rotina com gate (sub-vista rotinas)
      vista.definirSubvista('rotinas');
      await assentar();
      clicar(raiz.querySelector('article[data-c6-item-id="rotina-vigia-gate"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      const dlgRot = document.querySelector('dialog.n4t-dlg');
      assert.ok(dlgRot, 'diálogo Nível 3 abriu para rotina');
      assert.match(dlgRot.textContent, /agenda\.rotina\.aprovar/);
      clicar(dlgRot.querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);

      const postRot = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/rotinas/rotina-vigia-gate/aprovar');
      assert.ok(postRot, 'chamou POST /api/v1/agenda/rotinas/{id}/aprovar');
      assert.equal(postRot.cab['X-Nucleo-Acao'], '1');
      assert.ok(postRot.cab['Idempotency-Key']);
      assert.equal(postRot.corpo.hash_exec_sha256, HASH_ROTINA_GATE);
      assert.ok(postRot.corpo.desafio_id);
      assert.equal(pk.chamadas, 2, 'Passkey chamada 2 vezes');

      const cardRotDepois = raiz.querySelector('article[data-c6-item-id="rotina-vigia-gate"]');
      assert.equal(cardRotDepois.querySelector('[data-c6-badge="aprovacao"]').textContent, 'aprovado');
      assert.equal(cardRotDepois.querySelector('[data-acao="c6-aprovar"]'), null);
    } finally {
      pk.restaurar();
    }
  });

  test('editar chaves_refs em script valida entrada, confirma N3 com etag_base e grava GH_TOKEN', async () => {
    const mundo = new MundoAgendaC6();
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('scripts');
      await assentar();

      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-chaves"]'));
      await assentar();
      const dlgEdit = document.querySelector('dialog.n3b-dlg-tarefa');
      assert.ok(dlgEdit, 'diálogo de edição de chaves abriu');
      const textarea = dlgEdit.querySelector('[data-c6-chaves-input="1"]');

      // Entrada inválida (variável protegida PATH) é recusada antes de chamar N3
      textarea.value = 'PATH';
      clicar(dlgEdit.querySelector('[data-acao="c6-chaves-salvar"]'));
      await assentar();
      const errBox = dlgEdit.querySelector('[data-c6-dlg-erro="1"]');
      assert.equal(errBox.hidden, false);
      assert.match(errBox.textContent, /protegida/i);
      assert.equal(mundo.chamadas.filter((c) => c.metodo === 'PATCH').length, 0);

      // Entrada válida: GH_TOKEN
      textarea.value = 'GH_TOKEN';
      clicar(dlgEdit.querySelector('[data-acao="c6-chaves-salvar"]'));
      await assentar();

      const dlgN3 = document.querySelector('dialog.n4t-dlg');
      assert.ok(dlgN3, 'diálogo N3 abriu por cima para agenda.script.editar');
      assert.match(dlgN3.textContent, /agenda\.script\.editar/);
      assert.match(dlgN3.textContent, /GH_TOKEN/);
      clicar(dlgN3.querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);

      const patch = mundo.chamadas.find((c) => c.metodo === 'PATCH' && c.caminho === '/api/v1/agenda/scripts/script-so-actions-cota');
      assert.ok(patch, 'enviou PATCH /api/v1/agenda/scripts/{id}');
      assert.equal(patch.cab['X-Nucleo-Acao'], '1');
      assert.ok(patch.cab['Idempotency-Key']);
      assert.equal(patch.corpo.etag_base, 'etag-actions-1');
      assert.deepEqual(patch.corpo.chaves_refs, ['GH_TOKEN']);
      assert.equal(patch.corpo.codigo_vazia, null);
      assert.deepEqual(patch.corpo.env_nao_secreto, { LANG: 'C.UTF-8' });
      assert.ok(patch.corpo.desafio_id);

      const card = raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
      assert.equal(card.querySelector('[data-c6-chaves]').getAttribute('data-c6-chaves'), 'GH_TOKEN');
      assert.equal(card.querySelector('[data-c6-badge="aprovacao"]').textContent, 'pendente_n3');
      assert.equal(card.querySelector('[data-c6-hash]').getAttribute('title'), HASH_NOVO_APOS_EDIT);
    } finally {
      pk.restaurar();
    }
  });

  test('virar dono em lote (dono-lote): Selecionar todos em antigo → antigo→novo → novo→antigo → pausado', async () => {
    const mundo = new MundoAgendaC6();
    // Todos já aprovados para permitir virada para "novo"
    mundo.scripts[0].script.estado_aprovacao = 'aprovado';
    mundo.rotinas[0].script.estado_aprovacao = 'aprovado';
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('rotinas');
      await assentar();

      const btVirar = () => raiz.querySelector('[data-acao="c6-dono-lote"]');
      assert.equal(btVirar().disabled, true, 'botão Virar lote desabilitado sem seleção');

      // Atalho "Selecionar todos em antigo" na sub-vista rotinas (2 rotinas em antigo)
      clicar(raiz.querySelector('[data-acao="c6-sel-antigo"]'));
      assert.equal(Boolean(btVirar().disabled), false);
      assert.match(btVirar().textContent, /2/);

      // 1. Ida: antigo → novo (rotinas)
      clicar(btVirar());
      await assentar();
      const dlgLote1 = document.querySelector('dialog.n3b-dlg-tarefa');
      assert.ok(dlgLote1);
      assert.equal(dlgLote1.querySelector('[data-c6-direcao="1"]').value, 'antigo->novo');
      assert.equal(dlgLote1.querySelector('[data-c6-lote-itens="1"]').querySelectorAll('li').length, 2);
      clicar(dlgLote1.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);

      const postIda = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/dono-lote');
      assert.ok(postIda, 'chamou POST /api/v1/agenda/dono-lote (ida)');
      assert.equal(postIda.cab['X-Nucleo-Acao'], '1');
      assert.ok(postIda.cab['Idempotency-Key']);
      assert.deepEqual(postIda.corpo.item_ids, [
        'rotina-pura-sem-gate',
        'rotina-vigia-gate',
      ], 'item_ids ordenados em ordem ASCII');
      assert.equal(postIda.corpo.de, 'antigo');
      assert.equal(postIda.corpo.para, 'novo');
      assert.ok(postIda.corpo.desafio_id);

      // As 2 rotinas agora em "novo" e seleção limpa
      for (const art of raiz.querySelectorAll('article[data-c6-item-id]')) {
        assert.equal(art.getAttribute('data-c6-dono'), 'novo');
      }
      assert.equal(btVirar().disabled, true);

      // 2. Volta: selecionar as 2 rotinas em "novo" → diálogo sugere novo→antigo
      for (const id of ['rotina-pura-sem-gate', 'rotina-vigia-gate']) {
        const chk = raiz.querySelector(`input[data-c6-check="${id}"]`);
        chk.checked = true;
        chk.dispatch('change');
      }
      clicar(btVirar());
      await assentar();
      const dlgLote2 = document.querySelector('dialog.n3b-dlg-tarefa');
      assert.equal(dlgLote2.querySelector('[data-c6-direcao="1"]').value, 'novo->antigo', 'padrão volta quando todos estão em novo');
      clicar(dlgLote2.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);

      const postsLote = mundo.chamadas.filter((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/dono-lote');
      assert.equal(postsLote.length, 2);
      assert.deepEqual(postsLote[1].corpo.item_ids, ['rotina-pura-sem-gate', 'rotina-vigia-gate']);
      assert.equal(postsLote[1].corpo.de, 'novo');
      assert.equal(postsLote[1].corpo.para, 'antigo');
      assert.equal(raiz.querySelector('article[data-c6-item-id="rotina-pura-sem-gate"]').getAttribute('data-c6-dono'), 'antigo');
      assert.equal(raiz.querySelector('article[data-c6-item-id="rotina-vigia-gate"]').getAttribute('data-c6-dono'), 'antigo');

      // 3. Direção pausado: na sub-vista scripts, selecionar 1 script em antigo → escolher antigo->pausado
      vista.definirSubvista('scripts');
      await assentar();
      const chk3 = raiz.querySelector('input[data-c6-check="script-so-actions-cota"]');
      chk3.checked = true;
      chk3.dispatch('change');
      clicar(btVirar());
      await assentar();
      const dlgLote3 = document.querySelector('dialog.n3b-dlg-tarefa');
      const sel3 = dlgLote3.querySelector('[data-c6-direcao="1"]');
      sel3.value = 'antigo->pausado';
      sel3.dispatch('change');
      clicar(dlgLote3.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.equal(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').getAttribute('data-c6-dono'), 'pausado');
    } finally {
      pk.restaurar();
    }
  });

  test('tratamento de 403/409: sem Passkey orienta Conta → Passkeys, 409 hash/etag/A6/sem_aprovacao e cancelar não muta', async () => {
    const mundo = new MundoAgendaC6();
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('scripts');
      await assentar();

      // 1. Cancelar diálogo N3 não envia POST
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-cancelar"]'));
      await assentar();
      assert.equal(mundo.chamadas.filter((c) => c.caminho.endsWith('/aprovar')).length, 0);

      // 2. 409 auth.passkey_ausente na criação/exigência orienta ir em Conta → Passkeys e botão navega para /config/conta
      mundo.proximoErroDesafio = erroS44(409, 'auth.passkey_ausente', 'Nenhuma Passkey cadastrada nesta conta.');
      await capturarNavegacao(async (urls) => {
        clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
        await assentar(16);
        const banner = raiz.querySelector('[data-c6-erro="1"]');
        assert.ok(banner, 'banner de erro aparece na seção C6');
        assert.match(banner.textContent, /Conta → Passkeys/);
        const btIr = banner.querySelector('[data-acao="ir-passkeys"]');
        assert.ok(btIr, 'botão Ir para Conta → Passkeys presente');
        clicar(btIr);
        assert.deepEqual(urls, ['/config/conta']);
      });

      // 3. 409 script.hash_divergente ao aprovar
      mundo.proximoErroAprovar = erroS44(409, 'script.hash_divergente', 'O script mudou.');
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.match(raiz.querySelector('[data-c6-erro="1"]').textContent, /mudou depois da leitura/i);

      // 4. 409 agenda.etag_divergente ao editar chaves_refs mantém diálogo aberto com erro legível
      mundo.proximoErroEditar = erroS44(409, 'agenda.etag_divergente', 'ETag antiga.');
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-chaves"]'));
      await assentar();
      const dlgEd = document.querySelector('dialog.n3b-dlg-tarefa');
      dlgEd.querySelector('[data-c6-chaves-input="1"]').value = 'GH_TOKEN';
      clicar(dlgEd.querySelector('[data-acao="c6-chaves-salvar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.equal(dlgEd.open, true, 'diálogo continua aberto em erro 409');
      assert.match(dlgEd.querySelector('[data-c6-dlg-erro="1"]').textContent, /mudou desde a última leitura/i);
      dlgEd.close();

      // 5. 409 virada.script_sem_aprovacao no dono-lote
      clicar(raiz.querySelector('[data-acao="c6-sel-antigo"]'));
      clicar(raiz.querySelector('[data-acao="c6-dono-lote"]'));
      await assentar();
      const dlgLote = document.querySelector('dialog.n3b-dlg-tarefa');
      assert.match(dlgLote.querySelector('[data-c6-lote-avisos="1"]').textContent, /aprovação Nível 3/i, 'aviso prévio aparece no diálogo');
      clicar(dlgLote.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.equal(dlgLote.open, true);
      assert.match(dlgLote.querySelector('[data-c6-dlg-erro="1"]').textContent, /pendente de aprovação Nível 3/i);

      // 6. 403 auth.nivel3_requer_administrador no dono-lote
      mundo.proximoErroDonoLote = erroS44(403, 'auth.nivel3_requer_administrador', 'Requer administrador.');
      clicar(dlgLote.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar();
      clicar(document.querySelector('dialog.n4t-dlg').querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.match(dlgLote.querySelector('[data-c6-dlg-erro="1"]').textContent, /administrador/i);
      dlgLote.close();

      // 7. 409 auth.passkey_ausente durante o /confirmar do n4t-desafio.js exibe erro no diálogo N3
      //    e recarregar com 0 Passkeys exibe aviso proativo orientando Conta → Passkeys
      mundo.temPasskey = false;
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      const dlgSemPk = document.querySelector('dialog.n4t-dlg');
      clicar(dlgSemPk.querySelector('[data-acao="desafio-passkey"]'));
      await assentar(16);
      assert.match(dlgSemPk.querySelector('.alerta').textContent, /Nenhuma Passkey cadastrada/i);
      dlgSemPk.close();

      await vista.carregarSubvista('scripts', true);
      await assentar();
      const avisoSemPk = raiz.querySelector('[data-c6-sem-passkey="1"]');
      assert.ok(avisoSemPk, 'aviso proativo sem Passkey aparece quando GET /passkeys devolve []');
      assert.match(avisoSemPk.textContent, /Conta → Passkeys/);
    } finally {
      pk.restaurar();
    }
  });

  test('R2: 0 Passkeys faz curto-circuito sem gastar slot em auth_desafios e revalida ao cadastrar sem recarregar', async () => {
    const mundo = new MundoAgendaC6();
    mundo.temPasskey = false;
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('scripts');
      await assentar();

      assert.ok(raiz.querySelector('[data-c6-sem-passkey="1"]'), 'aviso proativo com 0 Passkeys');
      const desafiosAntes = mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length;

      // 1. Aprovar com 0 Passkeys: revalida /passkeys, NÃO cria desafio, mostra CTA Conta → Passkeys
      await capturarNavegacao(async (urls) => {
        clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
        await assentar(12);
        assert.equal(
          mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length,
          desafiosAntes,
          'não queima slot em /api/v1/auth/nivel3/desafios com 0 Passkeys',
        );
        const banner = raiz.querySelector('[data-c6-erro="1"]');
        assert.ok(banner, 'banner com CTA aparece');
        assert.match(banner.textContent, /Conta → Passkeys/);
        clicar(banner.querySelector('[data-acao="ir-passkeys"]'));
        assert.deepEqual(urls, ['/config/conta']);
      });

      // 2. Chaves com 0 Passkeys: erro no diálogo com CTA, sem criar desafio
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-chaves"]'));
      await assentar();
      const dlgEd = document.querySelector('dialog.n3b-dlg-tarefa');
      dlgEd.querySelector('[data-c6-chaves-input="1"]').value = 'GH_TOKEN';
      clicar(dlgEd.querySelector('[data-acao="c6-chaves-salvar"]'));
      await assentar(12);
      assert.equal(mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length, desafiosAntes);
      assert.ok(dlgEd.querySelector('[data-c6-dlg-erro="1"]').querySelector('[data-acao="ir-passkeys"]'));
      dlgEd.close();

      // 3. Dono-lote com 0 Passkeys: erro no diálogo com CTA, sem criar desafio
      clicar(raiz.querySelector('[data-acao="c6-sel-antigo"]'));
      clicar(raiz.querySelector('[data-acao="c6-dono-lote"]'));
      await assentar();
      const dlgLote = document.querySelector('dialog.n3b-dlg-tarefa');
      clicar(dlgLote.querySelector('[data-acao="c6-dono-lote-confirmar"]'));
      await assentar(12);
      assert.equal(mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length, desafiosAntes);
      assert.ok(dlgLote.querySelector('[data-c6-dlg-erro="1"]').querySelector('[data-acao="ir-passkeys"]'));
      dlgLote.close();

      // 4. Usuário cadastra Passkey em outra aba → próxima tentativa revalida e conclui sem recarga manual
      mundo.temPasskey = true;
      clicar(raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-aprovar"]'));
      await assentar();
      const dlgN3 = document.querySelector('dialog.n4t-dlg');
      assert.ok(dlgN3, 'diálogo N3 abriu após Passkey cadastrada');
      clicar(dlgN3.querySelector('[data-acao="desafio-passkey"]'));
      await assentar(24);
      assert.equal(
        raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-c6-badge="aprovacao"]').textContent,
        'aprovado',
      );
      assert.equal(raiz.querySelector('[data-c6-sem-passkey="1"]'), null, 'aviso 0 Passkeys sumiu');
    } finally {
      pk.restaurar();
    }
  });

  test('R2: guarda contra 401 (PS-C2/W-95), troca de área em voo e trava persistente u.c6AprovandoId sob SSE', async () => {
    const mundo = new MundoAgendaC6();
    globalThis.fetch = mundo.criarFetch();
    const pk = mockPasskeyOk();

    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new OrqAgenda.VistaAgenda(raiz);
      vista.definirSubvista('scripts');
      await assentar();

      // 1. Trava persistente u.c6AprovandoId sobrevive a vista.render() (SSE) enquanto /desafios está em voo
      let liberarDesafio;
      mundo.atrasoDesafio = () => new Promise((r) => { liberarDesafio = r; });
      const pAprov = N3.aprovarItemC6(vista, N3.unificarItensC6({ scripts: mundo.scripts }, { rotinas: mundo.rotinas })[0]);
      await assentar(4);
      assert.equal(vista.n3b.c6AprovandoId, 'script-so-actions-cota');
      vista.render(); // simula SSE re-renderizando os cartões
      for (const b of raiz.querySelectorAll('[data-acao="c6-aprovar"]')) {
        assert.equal(b.disabled, true, 'todos os botões Aprovar seguem travados após render');
      }
      for (const b of raiz.querySelectorAll('[data-acao="c6-chaves"]')) {
        assert.equal(b.disabled, true, 'botões Chaves seguem travados enquanto Aprovar está em voo');
      }
      // Trocar de área enquanto /desafios está pendente cancela o fluxo sem mutar a nova área
      E.iniciarTrocaArea('outra');
      E.emitir('area-trocada');
      liberarDesafio();
      await assentar(8);
      const dlgStale = document.querySelector('dialog.n4t-dlg');
      assert.ok(dlgStale, 'diálogo N3 abriu após resposta tardia de /desafios');
      // Mesmo se o usuário confirmar a Passkey no diálogo atrasado, a guarda de geração bloqueia POST /aprovar
      clicar(dlgStale.querySelector('[data-acao="desafio-passkey"]'));
      const okTroca = await pAprov;
      assert.equal(okTroca, false);
      assert.equal(vista.n3b.c6Erro, null, 'erro não vaza para a área seguinte');
      assert.equal(vista.n3b.c6AprovandoId, null, 'trava zerada na troca de área');
      assert.equal(vista.n3b.c6Filtro, 'todos', 'filtro resetado na troca de área');
      assert.equal(mundo.chamadas.filter((c) => c.caminho.endsWith('/aprovar')).length, 0);

      // 2. 401 durante POST /desafios limpa sessão, fecha diálogo Chaves aberto e NÃO grava c6Erro nem deixa vazar
      mundo.atrasoDesafio = null;
      prepararDom();
      Api.aoReceber401(() => E.limparEstado());
      try {
        const raiz2 = document.createElement('section');
        document.body.append(raiz2);
        const vista2 = new OrqAgenda.VistaAgenda(raiz2);
        vista2.definirSubvista('scripts');
        await assentar();
        vista2.n3b.c6Filtro = 'pendente_n3';
        clicar(raiz2.querySelector('article[data-c6-item-id="script-so-actions-cota"]').querySelector('[data-acao="c6-chaves"]'));
        await assentar();
        const dlgAntes401 = document.querySelector('dialog.n3b-dlg-tarefa');
        assert.equal(dlgAntes401.open, true);
        dlgAntes401.querySelector('[data-c6-chaves-input="1"]').value = 'GH_TOKEN';
        mundo.proximoErroDesafio = erroS44(401, 'auth.nao_autenticado', 'Sessão expirada.');
        clicar(dlgAntes401.querySelector('[data-acao="c6-chaves-salvar"]'));
        await assentar(16);
        assert.equal(E.estado.eu, null, '401 chamou limparEstado()');
        assert.equal(dlgAntes401.open, false, '401 fechou o diálogo Chaves via _conferirGeracao');
        assert.equal(vista2.n3b.c6Erro, null, '401 não grava c6Erro');
        assert.equal(vista2.n3b.c6Filtro, 'todos', '401 reseta c6Filtro');
        assert.equal(vista2.n3b.c6AprovandoId, null, '401 limpa c6AprovandoId');
        assert.equal(vista2.n3b.c6Dlg, null, '401 limpa referência de diálogo');
      } finally {
        Api.aoReceber401(() => {});
      }
    } finally {
      pk.restaurar();
    }
  });

  test('R2: detalhes exibem env_nao_secreto, codigo_vazia e contexto com M-73 (card e título do modal Chaves) e allowlist de estado', async () => {
    const mundo = new MundoAgendaC6();
    mundo.scripts[0].nome = 'script\u202Eoculto';
    mundo.scripts[0].script.env_nao_secreto = { LANG: 'C.UTF-8', EXTRA: 'abc\u200Bdef' };
    mundo.scripts[1].script.estado_aprovacao = 'estado-injetado';
    globalThis.fetch = mundo.criarFetch();

    const norm = N3.normalizarItemC6(mundo.scripts[1], 'script');
    assert.equal(norm.estado_aprovacao, 'pendente_n3', 'estado_aprovacao desconhecido cai na allowlist segura');

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new OrqAgenda.VistaAgenda(raiz);
    vista.definirSubvista('scripts');
    await assentar();

    const cardA = raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
    const envBox = cardA.querySelector('[data-c6-env="script-so-actions-cota"]');
    assert.ok(envBox, 'detalhe exibe env_nao_secreto');
    assert.match(envBox.textContent, /LANG=C\.UTF-8/);
    assert.ok(envBox.querySelector('.u-oculto'), 'M-73 revela ZWSP em env_nao_secreto');
    assert.match(cardA.textContent, /pessoa: leo · área: trabalho/);

    const cardB = raiz.querySelector('article[data-c6-item-id="script-backup-diario"]');
    assert.equal(cardB.querySelector('[data-c6-codigo-vazia="10"]').textContent, '10');

    // Modal Chaves revela bidi no h2 (título) e exibe faixa M-73
    clicar(cardA.querySelector('[data-acao="c6-chaves"]'));
    await assentar();
    const dlg = document.querySelector('dialog.n3b-dlg-tarefa');
    assert.ok(dlg.querySelector('h2').querySelector('.u-oculto'), 'título do modal Chaves usa T() (M-73)');
    assert.ok(dlg.querySelector('[data-m73]'), 'modal Chaves mostra faixa M-73 quando há oculto no nome');
    dlg.close();
  });

  test('R2: erro misto 503+404 exibe blocoErroN3b, erro após cache preserva leitura e 503 em /passkeys limpa cache 0', async () => {
    const mundo = new MundoAgendaC6();
    mundo.erroScripts = erroS44(503, 'servico.indisponivel', 'Banco ocupado.');
    mundo.erroRotinas = erroS44(404, 'recurso.nao_encontrado', 'Não encontrado.');
    globalThis.fetch = mundo.criarFetch();

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new OrqAgenda.VistaAgenda(raiz);
    vista.definirSubvista('scripts');
    await assentar();

    const sec1 = raiz.querySelector('[data-secao-c6="1"]');
    assert.ok(sec1, 'seção C6 aparece mesmo em 503 + 404');
    assert.equal(sec1.querySelector('[data-c6-vazio="1"]'), null, '503 + 404 não renderiza estado vazio falso');
    assert.ok(sec1.querySelector('[data-estado="erro"]') || /Banco ocupado|Não deu pra/i.test(sec1.textContent));

    // Carrega com 0 Passkeys → mostra aviso → 503 transitório em /passkeys limpa cache 0
    mundo.erroScripts = null;
    mundo.erroRotinas = null;
    mundo.temPasskey = false;
    await vista.carregarSubvista('scripts', true);
    await assentar();
    assert.ok(raiz.querySelector('[data-c6-sem-passkey="1"]'));

    mundo.erroPasskeys = erroS44(503, 'servico.indisponivel', 'Indisponível.');
    await vista.carregarSubvista('scripts', true);
    await assentar();
    assert.equal(vista.dados.c6Passkeys, null, '503 em /passkeys zera c6Passkeys em vez de manter 0 obsoleto');
    assert.equal(raiz.querySelector('[data-c6-sem-passkey="1"]'), null);

    // Ambas as rotas C6 falham após carga anterior → preserva leitura em cache com aviso de erro duplo
    mundo.erroPasskeys = null;
    mundo.erroScripts = erroS44(503, 'servico.indisponivel', 'Indisponível.');
    mundo.erroRotinas = erroS44(503, 'servico.indisponivel', 'Indisponível.');
    await vista.carregarSubvista('scripts', true);
    await assentar();
    const secCache = raiz.querySelector('[data-secao-c6="1"]');
    assert.equal(secCache.querySelectorAll('article[data-c6-item-id]').length, 2, 'mantém itens em cache na sub-vista scripts');
    assert.match(secCache.textContent, /Não foi possível atualizar scripts e rotinas do núcleo agora/);
  });

  test('#6033: Pausar e Ligar a rotina do núcleo mandam o etag, sem Passkey, e o cartão troca o botão', async () => {
    const mundo = new MundoAgendaC6();
    globalThis.fetch = mundo.criarFetch();
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new OrqAgenda.VistaAgenda(raiz);
    vista.definirSubvista('scripts');
    await assentar();

    const card = () => raiz.querySelector('article[data-c6-item-id="rotina-pura-sem-gate"]');
    const cardScr = () => raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
    assert.ok(cardScr().querySelector('[data-acao="c6-pausar"]'), 'script tem Pausar para administrador');
    clicar(cardScr().querySelector('[data-acao="c6-pausar"]'));
    await assentar();
    const postScr = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/scripts/script-so-actions-cota/pausar');
    assert.ok(postScr, 'chamou POST /agenda/scripts/.../pausar');
    assert.ok(cardScr().querySelector('[data-acao="c6-ligar"]'), 'depois de pausar script, o botão vira Ligar');
    clicar(cardScr().querySelector('[data-acao="c6-ligar"]'));
    await assentar();
    assert.ok(mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/scripts/script-so-actions-cota/ligar'), 'chamou POST /agenda/scripts/.../ligar');
    assert.ok(cardScr().querySelector('[data-acao="c6-pausar"]'));
    vista.definirSubvista('rotinas');
    await assentar();
    clicar(card().querySelector('[data-acao="c6-pausar"]'));
    await assentar();
    const post = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/rotinas/rotina-pura-sem-gate/pausar');
    assert.ok(post, 'chamou POST .../pausar');
    assert.equal(post.busca.get('etag_base'), 'etag-rot-2');
    assert.equal(mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length, 0, 'sem desafio N3');
    assert.ok(card().querySelector('[data-acao="c6-ligar"]'), 'depois de pausar, o botão vira Ligar');

    clicar(card().querySelector('[data-acao="c6-ligar"]'));
    await assentar();
    const lig = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/rotinas/rotina-pura-sem-gate/ligar');
    assert.equal(lig.busca.get('etag_base'), 'etag-rot-2+');
    assert.ok(card().querySelector('[data-acao="c6-pausar"]'));

    const susp = N3.erroNivel3Agenda(new Api.ErroApi(409, { codigo: 'agenda.item_suspenso', mensagem: 'x' }));
    assert.match(susp.texto, /suspensa/);
  });

  test('#106563: Rodar agora nos cartões C6 (rotina e script) chama /rodar sem Passkey, trata enfileirado, bloqueios e erros', async () => {
    const avisosEl = prepararDom('administrador');
    const mundo = new MundoAgendaC6();
    mundo.scripts[1].dono_motor = 'novo';
    mundo.rotinas[1].dono_motor = 'novo';
    globalThis.fetch = mundo.criarFetch();

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const vista = new OrqAgenda.VistaAgenda(raiz);
    vista.definirSubvista('rotinas');
    await assentar();

    // 1. Pendentes N3 não exibem Rodar agora.
    const cardRotGate = raiz.querySelector('article[data-c6-item-id="rotina-vigia-gate"]');
    assert.equal(cardRotGate.querySelector('[data-acao="c6-rodar"]'), null, 'rotina com gate pendente não exibe Rodar agora');

    // 2. Rotina em dono_motor=novo ligada dispara POST /api/v1/agenda/rotinas/{id}/rodar sem N3 e atualiza última execução.
    const cardRot = () => raiz.querySelector('article[data-c6-item-id="rotina-pura-sem-gate"]');
    const btRot = cardRot().querySelector('[data-acao="c6-rodar"]');
    assert.ok(btRot && !btRot.disabled, 'rotina ativa no motor novo tem Rodar agora habilitado');
    clicar(btRot);
    await assentar();

    const postRot = mundo.chamadas.find((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/rotinas/rotina-pura-sem-gate/rodar');
    assert.ok(postRot, 'chamou POST /api/v1/agenda/rotinas/{id}/rodar');
    assert.equal(postRot.cab['X-Nucleo-Acao'], '1');
    assert.ok(postRot.cab['Idempotency-Key']);
    assert.equal(mundo.chamadas.filter((c) => c.caminho === '/api/v1/auth/nivel3/desafios').length, 0, 'sem Passkey');
    assert.match(avisosEl.textContent, /Rotina disparada agora/i);
    assert.match(cardRot().querySelector('[data-c6-ultima="ok"]')?.textContent || '', /última: ok/);
    assert.deepEqual(respostaNoEsquema('POST', '/api/v1/agenda/rotinas/{id}/rodar', 202, { ok: true, execucao_id: 'agexec_manual_1' }), []);

    // 3. Script aprovado em dono_motor=novo (sub-vista scripts) dispara POST /api/v1/agenda/scripts/{id}/rodar com trava anti-duplo-clique.
    vista.definirSubvista('scripts');
    await assentar();
    const cardPend = raiz.querySelector('article[data-c6-item-id="script-so-actions-cota"]');
    assert.equal(cardPend.querySelector('[data-acao="c6-rodar"]'), null, 'script pendente N3 não exibe Rodar agora');
    let liberarRodar;
    const pAtraso = new Promise((r) => { liberarRodar = r; });
    mundo.atrasoRodar = () => pAtraso;
    const cardScr = () => raiz.querySelector('article[data-c6-item-id="script-backup-diario"]');
    clicar(cardScr().querySelector('[data-acao="c6-rodar"]'));
    await assentar(4);
    const btVoando = cardScr().querySelector('[data-acao="c6-rodar"]');
    assert.equal(btVoando.disabled, true, 'botão fica desabilitado em voo');
    assert.equal(btVoando.getAttribute('aria-busy'), 'true');
    assert.equal(btVoando.textContent, 'Disparando…');
    clicar(btVoando); // 2º clique em voo ignorado
    liberarRodar();
    mundo.atrasoRodar = null;
    await assentar();

    const postsScr = mundo.chamadas.filter((c) => c.metodo === 'POST' && c.caminho === '/api/v1/agenda/scripts/script-backup-diario/rodar');
    assert.equal(postsScr.length, 1, 'duplo clique em voo envia apenas 1 POST');
    assert.match(avisosEl.textContent, /Script disparado agora/i);
    assert.deepEqual(respostaNoEsquema('POST', '/api/v1/agenda/scripts/{id}/rodar', 202, { ok: true, execucao_id: 'agexec_manual_2' }), []);

    // Volta para sub-vista rotinas para passos 4–6
    vista.definirSubvista('rotinas');
    await assentar();

    // 4. Resposta 202 enfileirado=true avisa enfileiramento.
    mundo.enfileirarProximoRodar = true;
    clicar(cardRot().querySelector('[data-acao="c6-rodar"]'));
    await assentar();
    assert.match(avisosEl.textContent, /enfileirado/i);

    // 5. Pausar desabilita Rodar agora com dica; Ligar volta a habilitar.
    clicar(cardRot().querySelector('[data-acao="c6-pausar"]'));
    await assentar();
    const btPausado = cardRot().querySelector('[data-acao="c6-rodar"]');
    assert.equal(btPausado.disabled, true, 'rotina pausada desabilita Rodar agora');
    assert.match(btPausado.getAttribute('title') || '', /pausado/i);
    clicar(cardRot().querySelector('[data-acao="c6-ligar"]'));
    await assentar();
    assert.ok(!cardRot().querySelector('[data-acao="c6-rodar"]').disabled, 'após Ligar, Rodar agora habilita');

    // 6. Erro 409 agenda.item_em_execucao exibe faixa de erro legível.
    mundo.proximoErroRodar = erroS44(409, 'agenda.item_em_execucao', 'Já rodando.');
    clicar(cardRot().querySelector('[data-acao="c6-rodar"]'));
    await assentar();
    const banner = raiz.querySelector('[data-c6-erro="1"]');
    assert.ok(banner, 'erro ao rodar aparece na seção C6');
    assert.match(banner.textContent, /execução em andamento/i);

    // 7. Item suspenso (fora freio/nenhum) e item no motor antigo mostram Rodar agora desabilitado com dica.
    mundo.rotinas[1].suspensa_por = 'conta_suspensa';
    await vista.carregarSubvista('rotinas', true);
    await assentar();
    const btSusp = cardRot().querySelector('[data-acao="c6-rodar"]');
    assert.equal(btSusp.disabled, true, 'item suspenso por conta_suspensa desabilita Rodar agora');
    assert.match(btSusp.getAttribute('title') || '', /conta_suspensa/i);
    mundo.rotinas[1].suspensa_por = 'nenhum';

    mundo.rotinas[1].dono_motor = 'antigo';
    await vista.carregarSubvista('rotinas', true);
    await assentar();
    const btAntigo = cardRot().querySelector('[data-acao="c6-rodar"]');
    assert.equal(btAntigo.disabled, true, 'item em dono_motor=antigo desabilita Rodar agora');
    assert.match(btAntigo.getAttribute('title') || '', /motor novo/i);

    // 8. Somente leitura (C-F6) e serviço (S-24) não exibem Rodar agora.
    prepararDom('usuario', true);
    const raizRo = document.createElement('section');
    document.body.append(raizRo);
    const vistaRo = new OrqAgenda.VistaAgenda(raizRo);
    vistaRo.definirSubvista('rotinas');
    await assentar();
    assert.equal(raizRo.querySelectorAll('[data-acao="c6-rodar"]').length, 0, 'somente_leitura oculta Rodar agora');

    prepararDom('administrador', false);
    E.estado.eu.tipo_ator = 'servico';
    const raizSvc = document.createElement('section');
    document.body.append(raizSvc);
    const vistaSvc = new OrqAgenda.VistaAgenda(raizSvc);
    vistaSvc.definirSubvista('rotinas');
    await assentar();
    assert.equal(raizSvc.querySelectorAll('[data-acao="c6-rodar"]').length, 0, 'serviço oculta Rodar agora');
  });
});
