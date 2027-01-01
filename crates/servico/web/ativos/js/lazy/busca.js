// Paleta de busca rápida unificada (Ctrl+K / Ctrl+Shift+K) carregada sob demanda (C-33 / PS-C4).
// Delega para a paleta unificada de n3b-busca.js (0ms abertura, busca local + remota 180ms).

import { abrirPaletaUnificada, normBusca, interpretarPrefixo, limparRecentesBusca } from './n3b-busca.js';

export { normBusca, interpretarPrefixo, limparRecentesBusca };

export function abrirDialogoBusca(dep = {}) {
  return abrirPaletaUnificada({
    dep,
    modoTudo: dep.tudo === true,
    origem: dep.tudo === true ? 'tudo' : 'paleta',
    inicial: '',
  });
}
