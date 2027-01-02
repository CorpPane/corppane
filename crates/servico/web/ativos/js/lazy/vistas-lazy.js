// Instanciador sob demanda das vistas lazy da casca (C-33 / PS-C4).
// Carrega cada módulo de vista apenas na primeira ativação.

import { estado } from '../estado.js';

export async function instanciarVistaLazy(chave, raiz, dep) {
  if (!raiz) return null;
  if (chave === 'porti') {
    const m = await import('./vista-porti.js');
    return new m.VistaPorTi(raiz, { aoRecarregar: dep.aoRecarregarPorTi });
  }
  if (chave === 'conversas') {
    const m = await import('./vista-conversas.js');
    return new m.VistaConversas(raiz, { aoRecarregar: dep.aoRecarregarSessoes, aoNova: dep.aoNovaSessao });
  }
  if (chave === 'ideias') {
    const m = await import('./ideias.js');
    return new m.VistaIdeias(raiz, { aoNovoPedido: dep.aoNovoPedido });
  }
  if (chave === 'subir') {
    const m = await import('./orq-subir.js');
    return new m.VistaSubir(raiz);
  }
  if (chave === 'equipe') {
    const m = await import('./orq-equipe.js');
    return new m.VistaEquipe(raiz);
  }
  if (chave === 'agenda') {
    const m = await import('./orq-agenda.js');
    return new m.VistaAgenda(raiz);
  }
  if (chave === 'conhecimento') {
    const m = await import('./orq-conhecimento.js');
    return new m.VistaConhecimento(raiz);
  }
  if (chave === 'apps') {
    const m = await import('./apps-ext.js');
    return new m.VistaApps(raiz, {
      aoAbrirApp: dep.aoAbrirApp,
      aoNovoPedido: dep.aoNovoPedido,
      aoAbrirPasta: dep.aoAbrirPasta,
      aoCitar: dep.aoCitar,
      aoRecarregarApps: dep.aoRecarregarApps,
    });
  }
  if (chave === 'conexoes') {
    const m = await import('./conexoes.js');
    return new m.VistaConexoes(raiz, {
      aoNovaSessao: dep.aoNovaSessao,
      aoNovoPedido: dep.aoNovoPedido,
      obterAbas: dep.obterAbas,
    });
  }
  if (chave === 'config') {
    const m = await import('./config.js');
    return new m.VistaConfig(raiz, {
      aoSair: dep.aoSair,
      aoMudarTema: dep.aoMudarTema,
      obterPreferenciaTema: dep.obterPreferenciaTema,
      // Aparência: sem dependência do main.js (C-33), a VistaConfig usa definirAparencia/lerAparencia.
      aoMudarAparencia: dep.aoMudarAparencia,
      obterAparencia: dep.obterAparencia,
      aoRecarregarAreas: dep.aoRecarregarAreas,
      aoTrocarArea: dep.aoTrocarArea,
      aoAbrirPasta: dep.aoAbrirPasta,
    });
  }
  if (chave === 'arquivos') {
    if (estado.eu && estado.eu.capacidades && estado.eu.capacidades.arquivos_vps === false) {
      const m = await import('./areas.js');
      return new m.VistaAreaRoteiro(raiz, 'arquivos');
    }
    const m = await import('./arvore-vps.js');
    return m.montarVistaArquivos(raiz, {
      aoAbrirArquivo: dep.aoAbrirArquivo,
      aoCitar: dep.aoCitar,
    });
  }
  if (chave === 'navegador' || chave === 'terminal') {
    const m = await import('./areas.js');
    return new m.VistaAreaRoteiro(raiz, chave);
  }
  return null;
}
