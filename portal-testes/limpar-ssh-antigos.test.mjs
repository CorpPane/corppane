// Limpeza em lote de pedidos SSH S-24 antigos em Por ti › Permissões / Envios.
// Rodar: node --test portal-testes/limpar-ssh-antigos.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const sshLimparMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-ssh-limpar.js', import.meta.url));
test.after(() => desfazerDom());

const { estado } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

function prepararEstado(papel = 'administrador', somenteLeitura = false) {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: somenteLeitura, arquivada: false }];
}

function envioSsh(id, idadeHoras, srv = 'gcp-vps-us1-us-east1') {
  const agoraS = Math.floor(Date.now() / 1000);
  return {
    id,
    canal: 'servidor_ssh',
    servidor_id: `srv_${srv}`,
    servidor_slug: srv,
    destino: srv,
    area: 'trabalho',
    criado_em: agoraS - Math.round(idadeHoras * 3600),
    situacao: 'pendente',
  };
}

beforeEach(() => {
  prepararEstado();
});

describe('Limpeza de pedidos SSH S-24 antigos em Por ti', () => {
  test('pedidoSshAntigo distingue >= 24 h de pedidos recentes (segundos e milissegundos)', () => {
    const agoraMs = 1_798_765_000_000;
    assert.equal(sshLimparMod.pedidoSshAntigo({ canal: 'servidor_ssh', criado_em: Math.floor(agoraMs / 1000) - 48 * 3600 }, agoraMs), true);
    assert.equal(sshLimparMod.pedidoSshAntigo({ canal: 'servidor_ssh', criado_em: agoraMs - 25 * 3600 * 1000 }, agoraMs), true);
    assert.equal(sshLimparMod.pedidoSshAntigo({ canal: 'servidor_ssh', criado_em: Math.floor(agoraMs / 1000) - 3600 }, agoraMs), false);
    assert.equal(sshLimparMod.pedidoSshAntigo({ canal: 'conector', criado_em: Math.floor(agoraMs / 1000) - 72 * 3600 }, agoraMs), false);
  });

  test('criarFaixaLimparSsh aparece com pedidos antigos, abre prévia e remove somente >24h', async () => {
    const chamadas = [];
    const envios = [
      envioSsh('sp24_ant_1', 46, 'gcp-vps-us1-us-east1'),
      envioSsh('sp24_ant_2', 78, 'kvm4'),
      envioSsh('sp24_novo', 0.5, 'bot-pg-sp'),
    ];
    let renderizou = 0;
    const v = {
      n3a: { dados: { envios: [...envios] } },
      render: () => { renderizou += 1; },
    };

    const chamarMock = async (caminho, opts = {}) => {
      chamadas.push({ caminho, corpo: opts.corpo, chave: opts.chave });
      const b = opts.corpo || {};
      if (b.dry_run && !b.todos) {
        return {
          dados: {
            ok: true,
            dry_run: true,
            removidos: 2,
            expirados_saneados: 1,
            por_servidor: [
              { servidor_id: 'srv_gcp', slug: 'gcp-vps-us1-us-east1', quantidade: 1 },
              { servidor_id: 'srv_kvm4', slug: 'kvm4', quantidade: 1 },
            ],
          },
        };
      }
      if (b.dry_run && b.todos) {
        return {
          dados: {
            ok: true,
            dry_run: true,
            removidos: 3,
            expirados_saneados: 1,
            por_servidor: [
              { servidor_id: 'srv_gcp', slug: 'gcp-vps-us1-us-east1', quantidade: 1 },
              { servidor_id: 'srv_kvm4', slug: 'kvm4', quantidade: 1 },
              { servidor_id: 'srv_pg', slug: 'bot-pg-sp', quantidade: 1 },
            ],
          },
        };
      }
      return { dados: { ok: true, dry_run: false, removidos: 2, expirados_saneados: 1, por_servidor: [] } };
    };

    const faixa = sshLimparMod.criarFaixaLimparSsh(v, envios, { chamarImpl: chamarMock });
    assert.ok(faixa);
    assert.equal(faixa.classList.contains('com-antigos'), true);
    assert.match(faixa.textContent, /3 operações SSH pendentes · 2 com mais de 24 h/);

    const bt = faixa.querySelector('[data-acao="porti-limpar-ssh"]');
    assert.ok(bt);
    bt.dispatch('click');
    await esperar(30);

    const dlg = document.body.querySelector('dialog.limpeza-ssh-dlg');
    assert.ok(dlg, 'diálogo de prévia deve abrir');
    assert.match(dlg.textContent, /gcp-vps-us1-us-east1/);
    assert.match(dlg.textContent, /kvm4/);
    const btConf = dlg.querySelector('[data-ssh-limpar-confirmar]');
    assert.ok(btConf && !btConf.disabled);
    assert.match(btConf.textContent, /Remover 2 pedidos SSH/);

    btConf.dispatch('click');
    await esperar(30);

    const exec = chamadas.find((c) => c.corpo && c.corpo.dry_run === false);
    assert.ok(exec, 'deve chamar POST dry_run=false');
    assert.equal(exec.caminho, sshLimparMod.ROTA_LIMPAR_SSH);
    assert.equal(exec.corpo.min_idade_horas, 24);
    assert.equal(exec.corpo.todos, false);
    assert.ok(exec.chave, 'execução exige Idempotency-Key');
    assert.equal(v.n3a.dados.envios.length, 1);
    assert.equal(v.n3a.dados.envios[0].id, 'sp24_novo');
    assert.ok(renderizou >= 1);
    dlg.remove();
  });

  test('não mostra faixa em área somente leitura ou quando há apenas 1 pedido recente', () => {
    const v = { n3a: { dados: { envios: [] } }, render: () => {} };
    assert.equal(sshLimparMod.criarFaixaLimparSsh(v, [envioSsh('sp24_1', 1)]), null);
    prepararEstado('usuario', true);
    assert.equal(sshLimparMod.criarFaixaLimparSsh(v, [envioSsh('sp24_1', 50), envioSsh('sp24_2', 60)]), null);
  });
});
