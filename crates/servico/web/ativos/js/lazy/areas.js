// Tela de Arquivos, Navegador ou Terminal quando a vista é aberta como aba de vista:
// com a capacidade ligada, o navegador e o terminal abrem a aba real (navegador-aba.js e
// terminal-aba.js, pelo navegar() da casca); desligada, a tela diz em linguagem de produto
// quem liga e onde. Nada inventado, sem etapa interna do projeto no texto.

import { h, limpar, botao } from '../dom.js';
import { estado, areaAtual, ouvir, logado, emitir } from '../estado.js';
import { revelarEm } from '../revelar.js';
import { botaoPedirIa, pedidoLigarRecurso } from './pedir-ia.js';

const CAPACIDADE = { arquivos: 'arquivos_vps', navegador: 'navegador_interno', terminal: 'terminal' };
const SECAO_CONFIG = {
  arquivos: 'servico.toml, domínio do núcleo',
  navegador: 'servico.toml, seção [navegador]',
  terminal: 'servico.toml, seção [terminal]',
};

export const AREAS_ROTEIRO = {
  arquivos: {
    titulo: 'Arquivos',
    ligada: 'Os arquivos desta área abrem no painel lateral (Ctrl+\\).',
    desligada: 'Os arquivos da área estão desligados neste servidor. Quem administra liga o domínio do núcleo na configuração do serviço (servico.toml).',
  },
  navegador: {
    titulo: 'Navegador interno',
    abrir: 'Abrir navegador interno',
    ligada: 'O navegador interno abre numa aba própria, com a tela ao vivo e a opção de assumir o controle.',
    desligada: 'O navegador interno está desligado neste servidor. Quem administra liga na configuração do serviço (servico.toml, seção [navegador]).',
  },
  terminal: {
    titulo: 'Terminal',
    abrir: 'Abrir terminal',
    ligada: 'O terminal abre numa aba própria, na pasta da área ativa.',
    desligada: 'O terminal está desligado neste servidor. Quem administra liga na configuração do serviço (servico.toml, seção [terminal]).',
    soAdmin: 'O terminal deste servidor é só para quem administra.',
  },
};

/** `true` quando o servidor não desligou a capacidade (`/eu` sem `capacidades` conta como ligada). */
export function capacidadeLigada(chave, eu = estado.eu) {
  const k = CAPACIDADE[chave];
  return !(k && eu && eu.capacidades && eu.capacidades[k] === false);
}

export class VistaAreaRoteiro {
  constructor(raiz, chave) {
    this.raiz = raiz;
    this.chave = chave;
    this.cfg = AREAS_ROTEIRO[chave] || { titulo: chave, desligada: 'Indisponível neste servidor.' };
    this.corpo = h('div');
    limpar(raiz, h('div.vista-cab', h('h1', this.cfg.titulo)), this.corpo);
    ouvir('area-trocada', () => this.render());
    // W-95: sair / 401 apaga o nome e a pasta da área que estavam desenhados.
    ouvir('estado-limpo', () => limpar(this.corpo));
  }

  /** Mantida para a casca (abas guardam a sub-vista); esta tela não tem sub-vistas. */
  definirSubvista() {
    this.render();
  }

  texto() {
    const c = this.cfg;
    if (capacidadeLigada(this.chave)) return c.ligada || '';
    const admin = estado.eu && estado.eu.papel === 'administrador';
    return c.soAdmin && !admin ? `${c.soAdmin} ${c.desligada}` : c.desligada;
  }

  render() {
    if (!logado()) {
      limpar(this.corpo);
      return;
    }
    const ligada = capacidadeLigada(this.chave);
    const area = areaAtual();
    const linhaArea = h('div.apoio');
    // `caminho` só vem para admin (GET /api/v1/areas); quem não é admin vê só nome e id.
    revelarEm(linhaArea, `Área ativa: ${area.nome} (${area.id})${area.caminho ? ` · ${area.caminho}` : ''}`);
    const abrir = ligada && this.cfg.abrir
      ? botao(this.cfg.abrir, { classe: 'primario', 'data-acao': 'abrir-real' }, () => emitir('navegar', { vista: this.chave }))
      : null;
    const pedirIa = !ligada
      ? botaoPedirIa(
        () => pedidoLigarRecurso({
          titulo: this.cfg.titulo,
          detalhe: this.texto(),
          secaoConfig: SECAO_CONFIG[this.chave] || 'servico.toml',
        }),
        {
          classe: 'primario',
          origem: `area-${this.chave}-desligada`,
          rotuloAria: `Pedir pra IA ligar ${this.cfg.titulo}`,
        },
      )
      : null;
    const acoes = abrir || pedirIa ? h('div.acoes', abrir, pedirIa) : null;
    limpar(this.corpo,
      h(`div.em-breve.cartao${ligada ? '' : '.desligada'}`,
        h('h2', this.cfg.titulo),
        h('p', this.texto()),
        linhaArea,
        acoes,
      ),
    );
  }
}
