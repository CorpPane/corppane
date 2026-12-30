// Testes unitários e de DOM/UI para Configurações › Filtros de revisão + atalho "Sempre liberar…".

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { medirPacote, medirModulosLazy, auditar, WEB } from './medir.mjs';

const jsUrl = (rel) => pathToFileURL(join(WEB, 'ativos', 'js', rel)).href;

describe('Filtros de revisão — unidade, C-33 e contratos de UI', () => {
  it('mudancaExigeNivel3 só dispara quando cria/altera regra ativa privilegiada ou fora da pasta', async () => {
    const { mudancaExigeNivel3 } = await import(jsUrl('lazy/n4t-filtros-revisao.js'));
    const segura = { id: 'fr_1', ativa: true, fluxo: 'ssh', operacoes: ['executar'], alvo: null, funcionario_id: null, modo: 'prefixo', padrao: 'git pull', permitir_privilegiado: false, permitir_fora_da_pasta: false };
    const priv = { id: 'fr_2', ativa: true, fluxo: 'ssh', operacoes: ['executar'], alvo: 'kvm4', funcionario_id: null, modo: 'prefixo', padrao: 'systemctl restart app', permitir_privilegiado: true, permitir_fora_da_pasta: false };
    const fora = { id: 'fr_3', ativa: true, fluxo: 'sessao', operacoes: ['editar'], alvo: 'claude', funcionario_id: null, modo: 'prefixo', padrao: '/tmp/ok', permitir_privilegiado: false, permitir_fora_da_pasta: true };

    assert.equal(mudancaExigeNivel3([], [segura]), false);
    assert.equal(mudancaExigeNivel3([segura], [segura, priv]), true);
    assert.equal(mudancaExigeNivel3([segura], [segura, fora]), true);
    // Manter a privilegiada idêntica e adicionar outra segura não exige N3.
    assert.equal(mudancaExigeNivel3([priv], [priv, segura]), false);
    // Desativar ou remover a privilegiada não exige N3.
    assert.equal(mudancaExigeNivel3([priv], [{ ...priv, ativa: false }]), false);
    assert.equal(mudancaExigeNivel3([priv], []), false);
  });

  it('seção filtros-revisao registrada em SECOES_CONFIG, SECOES_CONFIG_URL e secaoVisivel', async () => {
    const { SECOES_CONFIG_URL } = await import(jsUrl('main.js'));
    const { SECOES_CONFIG } = await import(jsUrl('lazy/config.js'));
    assert.ok(SECOES_CONFIG_URL.includes('filtros-revisao'), 'main.js deve incluir filtros-revisao');
    assert.ok(SECOES_CONFIG.some(([id]) => id === 'filtros-revisao'), 'config.js deve incluir filtros-revisao');
    assert.deepEqual(SECOES_CONFIG_URL, SECOES_CONFIG.map(([id]) => id));
  });

  it('atalho Sempre liberar… presente nos cartões de Por ti › Envios e Permissão de sessão', () => {
    const porti = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'n3a-porti.js'), 'utf8');
    const perm = readFileSync(join(WEB, 'ativos', 'js', 'permissao.js'), 'utf8');
    assert.ok(porti.includes("'envio-sempre-liberar'"), 'n3a-porti.js deve expor data-acao envio-sempre-liberar');
    assert.ok(porti.includes("import('./n4t-filtros-revisao.js')"), 'n3a-porti.js deve carregar n4t-filtros-revisao sob demanda');
    assert.ok(perm.includes("'perm-sempre-liberar'"), 'permissao.js deve expor data-acao perm-sempre-liberar');
    assert.ok(perm.includes("import('./lazy/n4t-filtros-revisao.js')"), 'permissao.js deve carregar n4t-filtros-revisao sob demanda');
    assert.ok(perm.includes("p.tipo_ferramenta !== 'trocar_modo'"), 'permissao.js nunca oferece atalho para trocar_modo');
  });

  it('orçamento C-33 inicial, lazy e auditoria estática TW-16/PS-C4 permanecem verdes', () => {
    const inicial = medirPacote(WEB);
    assert.ok(inicial.dentro, `Pacote inicial estourou C-33: ${inicial.gzipKiB.toFixed(2)} KiB`);
    const lazy = medirModulosLazy(WEB);
    assert.ok(lazy.dentro, 'Algum módulo lazy passou de 60 KiB');
    const mod = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/n4t-filtros-revisao.js');
    assert.ok(mod && mod.dentro, 'n4t-filtros-revisao.js ausente ou acima de 60 KiB');
    const aud = auditar(WEB);
    assert.equal(aud.violacoes.length, 0, `Violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  });
});
