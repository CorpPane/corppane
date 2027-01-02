// Sincronização em nuvem (Cloudflare R2, Google Drive, GitHub) — módulo lazy.
// Invariantes: zero bytes na Faixa 1, só createElement/textContent (C-8/PS-C4), zero style inline,
// segredos sempre no Cofre (cofre://<nome>), nunca enviados nem exibidos aqui.

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, lista, obj, enc, ler, mudar, textoErro, vazioN4, Recurso,
  tabela, seletor, dialogoForm, confirmarDestrutivo, cabSecao, resumoTopo, seloEstado,
  bytesCurto, abasInternas,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';

export const PROVEDORES_NUVEM = Object.freeze([
  ['r2', 'Cloudflare R2'],
  ['google_drive', 'Google Drive'],
  ['github', 'GitHub'],
]);

const ROTULO_CURTO = Object.freeze({
  r2: 'R2',
  google_drive: 'Drive',
  github: 'GitHub',
});

const souPessoa = () => !!estado.eu && estado.eu.tipo_ator === 'pessoa';
const souAdminPessoa = () => souAdmin() && souPessoa();

let cssNuvemCarregado = false;
export function garantirCssNuvem() {
  if (cssNuvemCarregado || typeof document === 'undefined' || !document.head) return;
  cssNuvemCarregado = true;
  if (document.getElementById('css-lazy-nuvem-arquivos')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-nuvem-arquivos';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/nuvem-arquivos.css', import.meta.url).href;
  document.head.append(link);
}

/** Rótulo curto do provedor para selos e badges. */
export function rotuloProvedor(provedor) {
  const p = txt(provedor).toLowerCase();
  return ROTULO_CURTO[p] || (p ? p.toUpperCase() : 'Nuvem');
}

/** Selo compacto de nuvem (Área e Drive). Devolve null quando não há vínculo. */
export function seloNuvem(nuvem) {
  if (!nuvem || typeof nuvem !== 'object') return null;
  garantirCssNuvem();
  const prov = rotuloProvedor(nuvem.provedor);
  const est = txt(nuvem.estado_local || nuvem.estado);
  const soNuvem = est === 'somente_nuvem';
  const rotulo = soNuvem ? `${prov} · só na nuvem` : `${prov} · nuvem`;
  const nomeDest = txt(nuvem.destino_nome);
  const titulo = soNuvem
    ? `Arquivo somente na nuvem (${nomeDest || prov}). Abre em fluxo ou pode ser trazido pro disco.`
    : `Sincronizado com ${nomeDest || prov} (${est || 'sincronizado'}).`;
  return h(`span.selo.nuvem-selo${soNuvem ? '.nuvem-selo-so' : ''}`, {
    title: titulo,
    'data-nuvem-provedor': txt(nuvem.provedor),
    'data-nuvem-estado': est,
  }, rotulo);
}

/** Faixa de aviso no visualizador de arquivo/Drive para itens somente na nuvem. */
export function faixaSomenteNuvem({ nuvem, aoTrazer, ocupado = false } = {}) {
  garantirCssNuvem();
  const prov = rotuloProvedor(nuvem && nuvem.provedor);
  const destino = txt(nuvem && nuvem.destino_nome);
  const bt = aoTrazer
    ? botao(ocupado ? 'Trazendo pro disco…' : 'Trazer pro disco local', {
      classe: 'primario pequeno',
      icone: 'baixar',
      disabled: ocupado ? true : undefined,
      'data-acao': 'nuvem-trazer-local',
    }, aoTrazer)
    : null;
  return h('div.nuvem-faixa-vis', { role: 'note', 'data-nuvem-faixa': 'somente_nuvem' },
    h('div.nuvem-faixa-txt',
      seloNuvem({ ...(nuvem || {}), estado: 'somente_nuvem' }),
      h('span', `Este arquivo está guardado em ${destino || prov} sem ocupar espaço local. Você pode visualizar em fluxo ou baixar uma cópia pro disco.`),
    ),
    bt ? h('div.nuvem-faixa-acoes', bt) : null,
  );
}

function destinoDaArea(d, areaAlvo) {
  return !d.area_id || !areaAlvo || d.area_id === areaAlvo;
}

function destinoGravavelNaArea(d, areaAlvo) {
  return d.ativo !== false && !d.somente_leitura && destinoDaArea(d, areaAlvo);
}

function destinoIndexavelNaArea(d, areaAlvo) {
  return d.ativo !== false && d.provedor !== 'github' && destinoDaArea(d, areaAlvo);
}

/** Lista destinos configurados (sem segredos). */
export async function listarDestinosNuvem(sinal) {
  const { dados } = await ler('/api/v1/nuvem/destinos', sinal);
  return lista(dados && dados.destinos);
}

/** Diálogo reutilizável (Árvore da Área e Drive) para enviar ou arquivar na nuvem. */
export async function abrirDialogoEnviarNuvem({
  area,
  origem = 'area',
  caminho = '',
  driveArquivoId = null,
  nome = '',
  liberarLocal = false,
  aoConcluir,
} = {}) {
  garantirCssNuvem();
  carregarCssN4();
  const areaAlvo = txt(area || estado.areaAtiva);
  if (!areaAlvo) {
    avisar('Nenhuma área ativa selecionada.', true);
    return;
  }
  let destinos = [];
  try {
    destinos = (await listarDestinosNuvem()).filter((d) => destinoGravavelNaArea(d, areaAlvo));
  } catch (e) {
    avisar(textoErro(e), true);
    return;
  }
  if (!destinos.length) {
    avisar('Nenhum destino de nuvem ativo e gravável disponível para esta área. Cadastre R2, Google Drive ou GitHub em Conexões → Nuvem.', true);
    return;
  }

  const selDest = seletor(
    'Destino de nuvem',
    destinos.map((d) => [txt(d.id), `${txt(d.nome)} (${rotuloProvedor(d.provedor)})`]),
    txt(destinos[0].id),
    { name: 'destino_id', 'data-campo': 'nuvem-destino' },
  );
  const chkLiberar = h('input', {
    type: 'checkbox',
    checked: liberarLocal ? true : undefined,
    'data-campo': 'nuvem-liberar-local',
  });
  const nomeExibir = nome || (caminho ? caminho.split('/').pop() : `arquivo #${driveArquivoId}`);

  dialogoForm({
    titulo: liberarLocal ? 'Arquivar na nuvem e liberar espaço' : 'Enviar para a nuvem',
    rotuloOk: liberarLocal ? 'Arquivar na nuvem' : 'Enviar agora',
    corpo: [
      h('p.nuvem-ajuda', 'Arquivo: ', h('span.nuvem-caminho', seguro(nomeExibir))),
      h('label.rotulo', 'Destino', selDest),
      h('label.nuvem-chk-linha',
        chkLiberar,
        h('span', 'Liberar espaço no disco local após confirmar integridade (SHA-256). O arquivo continua na lista e pode ser visualizado ou baixado sob demanda.'),
      ),
    ],
    async enviar() {
      const corpo = {
        destino_id: selDest.value,
        origem,
        liberar_local: chkLiberar.checked,
      };
      if (origem === 'drive') corpo.drive_arquivo_id = Number(driveArquivoId);
      else corpo.caminho = caminho;
      await mudar('POST', `/api/v1/areas/${enc(areaAlvo)}/nuvem/enviar`, corpo);
      avisar(chkLiberar.checked ? 'Arquivado na nuvem e espaço local liberado.' : 'Arquivo sincronizado com a nuvem.');
      if (aoConcluir) await aoConcluir();
      return true;
    },
  });
}

/** Hidrata um arquivo somente_nuvem trazendo cópia validada pro disco local. */
export async function executarTrazerDisco({
  area,
  vinculoId = '',
  origem = 'area',
  caminho = '',
  driveArquivoId = null,
  aoConcluir,
} = {}) {
  const areaAlvo = txt(area || estado.areaAtiva);
  const corpo = {};
  if (vinculoId) corpo.vinculo_id = vinculoId;
  else if (origem === 'drive' && driveArquivoId != null) {
    corpo.origem = 'drive';
    corpo.drive_arquivo_id = Number(driveArquivoId);
  } else {
    corpo.origem = origem;
    corpo.caminho = caminho;
  }
  try {
    await mudar('POST', `/api/v1/areas/${enc(areaAlvo)}/nuvem/trazer`, corpo);
    avisar('Arquivo trazido para o disco local com integridade conferida.');
    if (aoConcluir) await aoConcluir();
    return true;
  } catch (e) {
    avisar(textoErro(e), true);
    return false;
  }
}

/** Remove apenas o vínculo local ou também apaga o objeto remoto (admin + Nível 3). */
export function executarDesvincularNuvem({ area, vinculoId, caminho = '', nome = '', aoConcluir } = {}) {
  garantirCssNuvem();
  carregarCssN4();
  const areaAlvo = txt(area || estado.areaAtiva);
  const podeApagarRemoto = souAdminPessoa();
  const chkRemoto = podeApagarRemoto
    ? h('input', { type: 'checkbox', 'data-campo': 'nuvem-apagar-remoto' })
    : null;
  const alvoNome = nome || caminho || vinculoId;

  dialogoForm({
    titulo: 'Desvincular arquivo da nuvem',
    rotuloOk: 'Desvincular',
    perigo: true,
    corpo: [
      h('p', 'Remover o vínculo de ', h('span.nuvem-caminho', seguro(alvoNome)), ' nesta área.'),
      chkRemoto
        ? h('label.nuvem-chk-linha',
          chkRemoto,
          h('span', 'Apagar também o arquivo no provedor remoto (irreversível; exige confirmação de Nível 3).'),
        )
        : h('p.nuvem-ajuda', 'O objeto no provedor remoto permanece intacto; apenas o administrador pode apagar remotamente.'),
    ],
    async enviar() {
      const apagarRemoto = !!(chkRemoto && chkRemoto.checked);
      let desafioId;
      if (apagarRemoto) {
        const prov = await obterDesafio('admin_nivel3', {
          acao_codigo: 'nuvem.vinculo.apagar_remoto',
          alvo: { area: areaAlvo, vinculo_id: vinculoId, apagar_remoto: true },
        });
        if (!prov) return false;
        desafioId = prov.desafio_id;
      }
      const corpo = { apagar_remoto: apagarRemoto };
      if (desafioId) corpo.desafio_id = desafioId;
      await mudar('DELETE', `/api/v1/areas/${enc(areaAlvo)}/nuvem/vinculos/${enc(vinculoId)}`, corpo);
      avisar(apagarRemoto ? 'Vínculo e objeto remoto apagados.' : 'Vínculo removido localmente.');
      if (aoConcluir) await aoConcluir();
      return true;
    },
  });
}

// ------------------------------------------------------------ Painel Conexões → Nuvem

export class PainelNuvemArquivos {
  constructor({ aoMudar, aoIrChaves } = {}) {
    garantirCssNuvem();
    carregarCssN4();
    this.aoIrChaves = aoIrChaves || (() => {});
    this.aba = 'destinos';
    this.filtroVinculo = 'todos';
    this.rec = new Recurso(async (sinal) => {
      const area = txt(estado.areaAtiva);
      const reqs = [ler('/api/v1/nuvem/destinos', sinal)];
      if (area) {
        reqs.push(
          ler(`/api/v1/areas/${enc(area)}/nuvem/vinculos`, sinal).catch(() => ({ dados: { vinculos: [] } })),
          ler(`/api/v1/areas/${enc(area)}/nuvem/politicas`, sinal).catch(() => ({ dados: { politicas: [] } })),
          ler(`/api/v1/areas/${enc(area)}/nuvem/trabalhos`, sinal).catch(() => ({ dados: { trabalhos: [] } })),
        );
      }
      const [rDest, rVinc, rPol, rTrab] = await Promise.all(reqs);
      return {
        area,
        destinos: lista(rDest && rDest.dados && rDest.dados.destinos),
        vinculos: lista(rVinc && rVinc.dados && rVinc.dados.vinculos),
        politicas: lista(rPol && rPol.dados && rPol.dados.politicas),
        trabalhos: lista(rTrab && rTrab.dados && rTrab.dados.trabalhos),
      };
    }, { aoMudar });
  }

  zerar() {
    this.rec.zerar();
  }

  carregar(forcar) {
    return this.rec.carregar(forcar);
  }

  render(alvo) {
    garantirCssNuvem();
    this.carregar();
    const no = this.rec.render((d) => this.desenhar(d), 3);
    if (alvo) limpar(alvo, no);
    return no;
  }

  desenhar(d) {
    const dests = lista(d.destinos);
    const vincs = lista(d.vinculos);
    const pols = lista(d.politicas);
    const trabs = lista(d.trabalhos);
    const soNuvem = vincs.filter((v) => (v.estado_local || v.estado) === 'somente_nuvem');
    const bytesSoNuvem = soNuvem.reduce((acc, v) => acc + (Number(v.tamanho_bytes) || 0), 0);
    const polAtivas = pols.filter((p) => p.habilitada && !p.pausada).length;

    const abas = abasInternas(
      'Seções de sincronização em nuvem',
      [
        ['destinos', 'Destinos', dests.length || null],
        ['vinculos', 'Vínculos', vincs.length || null],
        ['politicas', 'Políticas', polAtivas || null],
        ['trabalhos', 'Transferências', trabs.filter((t) => t.estado === 'rodando' || t.estado === 'pendente').length || null],
      ],
      this.aba,
      (id) => {
        this.aba = id;
        this.rec.aoMudar();
      },
      'nuvem',
    );

    let corpoAba;
    if (this.aba === 'vinculos') corpoAba = this.secaoVinculos(d);
    else if (this.aba === 'politicas') corpoAba = this.secaoPoliticas(d);
    else if (this.aba === 'trabalhos') corpoAba = this.secaoTrabalhos(d);
    else corpoAba = this.secaoDestinos(d);

    return h('div.nuvem-painel', { 'data-painel-nuvem': this.aba },
      resumoTopo([
        [dests.filter((x) => x.ativo !== false).length, 'Destinos ativos', 'ok'],
        [vincs.length, 'Arquivos vinculados'],
        [bytesCurto(bytesSoNuvem), `${soNuvem.length} só na nuvem`, soNuvem.length ? 'marca' : ''],
        [polAtivas, 'Políticas automáticas'],
      ]),
      abas.barra,
      corpoAba,
    );
  }

  secaoDestinos(d) {
    const dests = lista(d.destinos);
    const admin = souAdminPessoa();
    const acoesTopo = [
      botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar', 'data-acao': 'nuvem-recarregar' }, () => this.rec.carregar(true)),
    ];
    const destsIndexaveis = d.area ? dests.filter((x) => destinoIndexavelNaArea(x, d.area)) : [];
    if (destsIndexaveis.length && d.area) {
      acoesTopo.push(botao('Indexar pasta remota', { classe: 'pequeno', icone: 'pasta', 'data-acao': 'nuvem-indexar' }, () => this.dialogoIndexar(d)));
    }
    if (admin) {
      acoesTopo.push(botao('Novo destino', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'nuvem-novo-destino' }, () => this.dialogoDestino()));
    }

    const cab = cabSecao(
      'Destinos de nuvem',
      'Conecte Cloudflare R2, Google Drive ou GitHub usando chaves guardadas no Cofre. Arquivos arquivados continuam visíveis na lista e abrem em fluxo sob demanda.',
      ...acoesTopo,
    );

    if (!dests.length) {
      return h('div.nuvem-painel',
        cab,
        vazioN4(
          'Nenhum destino configurado ainda',
          'Cadastre um bucket Cloudflare R2, uma pasta do Google Drive ou um repositório GitHub para enviar, arquivar e indexar arquivos.',
          admin ? botao('Cadastrar destino', { classe: 'primario', icone: 'novo' }, () => this.dialogoDestino()) : null,
        ),
      );
    }

    const linhas = dests.map((dest) => {
      const cfg = obj(dest.config);
      const detalhe = dest.provedor === 'r2'
        ? `${txt(cfg.bucket)}${cfg.prefixo ? '/' + txt(cfg.prefixo) : ''}`
        : dest.provedor === 'google_drive'
          ? `Pasta ${txt(cfg.pasta_raiz_id)}`
          : `${txt(cfg.owner || cfg.dono)}/${txt(cfg.repo || cfg.repositorio)}${(cfg.ramo || cfg.branch) ? '@' + txt(cfg.ramo || cfg.branch) : ''}`;

      const btTestar = admin
        ? botao('Testar', { classe: 'fantasma pequeno', 'data-acao': 'nuvem-testar' }, async () => {
          try {
            const { dados } = await mudar('POST', `/api/v1/nuvem/destinos/${enc(dest.id)}/testar`, {});
            avisar(txt(dados && dados.detalhe, 'Conexão validada com sucesso.'));
            this.rec.carregar(true);
          } catch (e) {
            avisar(textoErro(e), true);
          }
        })
        : null;
      const btIndexar = d.area && destinoIndexavelNaArea(dest, d.area)
        ? botao('Indexar', { classe: 'fantasma pequeno', 'data-acao': 'nuvem-indexar-dest' }, () => this.dialogoIndexar(d, dest.id))
        : null;
      const btRemover = admin
        ? botao('Remover', { classe: 'fantasma pequeno perigo', 'data-acao': 'nuvem-remover-destino' }, () => this.removerDestino(dest))
        : null;

      return h('tr', { 'data-nuvem-destino': txt(dest.id) },
        h('td.nuvem-td-princ', { 'data-label': 'Destino' }, h('strong', seguro(dest.nome)), h('div.apoio.nuvem-caminho', seguro(detalhe))),
        h('td', { 'data-label': 'Provedor' }, h('span.selo.nuvem-selo', rotuloProvedor(dest.provedor))),
        h('td', { 'data-label': 'Chave no Cofre' }, h('span.mono', seguro(dest.cofre_ref || 'No Cofre'))),
        h('td', { 'data-label': 'Escopo' }, dest.area_id ? h('span.mono', seguro(dest.area_id)) : h('span.apoio', 'Global')),
        h('td', { 'data-label': 'Estado' }, seloEstado(dest.ativo === false ? 'desligado' : 'ativo')),
        h('td.nuvem-td-acoes', { 'data-label': 'Ações' }, h('div.nuvem-acoes-cel', btTestar, btIndexar, btRemover)),
      );
    });

    return h('div.nuvem-painel',
      cab,
      h('div.nuvem-tab-wrap.nuvem-tab-cards', tabela('Destinos de nuvem', ['Destino', 'Provedor', 'Chave no Cofre', 'Escopo', 'Estado', 'Ações'], linhas)),
    );
  }

  secaoVinculos(d) {
    const vincs = lista(d.vinculos);
    const destPorId = new Map(lista(d.destinos).map((x) => [x.id, x]));
    const estV = (v) => v.estado_local || v.estado;
    const filtrados = vincs.filter((v) => {
      if (this.filtroVinculo === 'somente_nuvem') return estV(v) === 'somente_nuvem';
      if (this.filtroVinculo === 'sincronizado') return estV(v) === 'local_e_nuvem' || estV(v) === 'sincronizado';
      if (this.filtroVinculo === 'drive') return v.origem === 'drive';
      return true;
    });

    const filtros = h('div.nuvem-filtros', { role: 'group', 'aria-label': 'Filtrar vínculos' },
      [
        ['todos', `Todos (${vincs.length})`],
        ['somente_nuvem', `Só na nuvem (${vincs.filter((x) => estV(x) === 'somente_nuvem').length})`],
        ['sincronizado', `No disco + nuvem (${vincs.filter((x) => estV(x) === 'local_e_nuvem' || estV(x) === 'sincronizado').length})`],
        ['drive', `Drive (${vincs.filter((x) => x.origem === 'drive').length})`],
      ].map(([id, rot]) => botao(rot, {
        classe: this.filtroVinculo === id ? 'primario pequeno' : 'fantasma pequeno',
        'aria-pressed': this.filtroVinculo === id ? 'true' : 'false',
        'data-filtro-vinculo': id,
      }, () => {
        this.filtroVinculo = id;
        this.rec.aoMudar();
      })),
    );

    const linhas = filtrados.map((v) => {
      const dest = destPorId.get(v.destino_id);
      const estadoAtual = estV(v);
      const selo = seloNuvem({
        provedor: v.provedor || (dest ? dest.provedor : ''),
        destino_nome: v.destino_nome || (dest ? dest.nome : ''),
        estado: estadoAtual,
      });
      const btTrazer = estadoAtual === 'somente_nuvem'
        ? botao('Trazer pro disco', { classe: 'primario pequeno', icone: 'baixar', 'data-acao': 'nuvem-trazer' }, () => executarTrazerDisco({
          area: d.area,
          vinculoId: v.id,
          aoConcluir: () => this.rec.carregar(true),
        }))
        : null;
      const btDesv = botao('Desvincular', { classe: 'fantasma pequeno perigo', 'data-acao': 'nuvem-desvincular' }, () => executarDesvincularNuvem({
        area: d.area,
        vinculoId: v.id,
        caminho: v.caminho_rel,
        aoConcluir: () => this.rec.carregar(true),
      }));
      return h('tr', { 'data-nuvem-vinculo': txt(v.id) },
        h('td.nuvem-td-princ', { 'data-label': 'Caminho' }, h('span.nuvem-caminho', seguro(v.caminho_rel))),
        h('td', { 'data-label': 'Origem' }, h('span.selo', v.origem === 'drive' ? 'Drive' : 'Área')),
        h('td', { 'data-label': 'Estado' }, selo),
        h('td.num', { 'data-label': 'Tamanho' }, bytesCurto(v.tamanho_bytes)),
        h('td', { 'data-label': 'Último sync' }, quando(v.sincronizado_em || v.ultimo_sync_em)),
        h('td.nuvem-td-acoes', { 'data-label': 'Ações' }, h('div.nuvem-acoes-cel', btTrazer, btDesv)),
      );
    });

    return h('div.nuvem-painel',
      cabSecao(
        'Vínculos desta área',
        'Arquivos sincronizados ou somente na nuvem continuam aparecendo na lista de arquivos e podem ser reproduzidos em fluxo ou trazidos pro disco local.',
        botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => this.rec.carregar(true)),
      ),
      filtros,
      h('div.nuvem-tab-wrap.nuvem-tab-cards', tabela('Vínculos na nuvem', ['Caminho', 'Origem', 'Estado', 'Tamanho', 'Último sync', 'Ações'], linhas)),
    );
  }

  secaoPoliticas(d) {
    const pols = lista(d.politicas);
    const dests = lista(d.destinos);
    const destsAtivos = dests.filter((x) => destinoGravavelNaArea(x, d.area));
    const destPorId = new Map(dests.map((x) => [x.id, x]));
    const admin = souAdminPessoa();

    const cab = cabSecao(
      'Políticas automáticas (opt-in)',
      'Desligadas por padrão. Quando habilitadas, enviam ou arquivam arquivos antigos acima do tamanho mínimo sem nunca apagar sem confirmar integridade.',
      admin && destsAtivos.length
        ? botao('Nova política', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'nuvem-nova-politica' }, () => this.dialogoPolitica(d))
        : null,
    );

    if (!pols.length) {
      return h('div.nuvem-painel',
        cab,
        vazioN4(
          'Nenhuma política automática nesta área',
          'Você pode arquivar arquivos manualmente pela árvore ou criar uma regra opt-in (ex.: descarregar vídeos após 7 dias sem uso).',
          admin && destsAtivos.length ? botao('Criar política', { classe: 'primario', icone: 'novo' }, () => this.dialogoPolitica(d)) : null,
        ),
      );
    }

    const linhas = pols.map((p) => {
      const dest = destPorId.get(p.destino_id);
      const est = !p.habilitada ? 'desligada' : p.pausada ? 'pausada' : 'ativa';
      const btPausar = admin
        ? botao(p.pausada ? 'Retomar' : 'Pausar', { classe: 'fantasma pequeno', 'data-acao': 'nuvem-pausar-politica' }, () => this.alternarPausaPolitica(d.area, p))
        : null;
      const btRem = admin
        ? botao('Remover', { classe: 'fantasma pequeno perigo', 'data-acao': 'nuvem-remover-politica' }, () => this.removerPolitica(d.area, p))
        : null;
      return h('tr', { 'data-nuvem-politica': txt(p.id) },
        h('td.nuvem-td-princ', { 'data-label': 'Prefixo' }, h('span.nuvem-caminho', seguro(p.prefixo_caminho || '(toda a área)'))),
        h('td', { 'data-label': 'Destino' }, seguro(dest ? dest.nome : p.destino_id)),
        h('td', { 'data-label': 'Modo' }, h('span.selo', p.modo === 'descarregar' ? 'Arquivar (liberar disco)' : 'Copiar (manter local)')),
        h('td.num', { 'data-label': 'Critério' }, `${Number(p.dias_inativo) || 0}d · ≥ ${bytesCurto(p.tamanho_min_bytes)}`),
        h('td', { 'data-label': 'Estado' }, seloEstado(est)),
        h('td.nuvem-td-acoes', { 'data-label': 'Ações' }, h('div.nuvem-acoes-cel', btPausar, btRem)),
      );
    });

    return h('div.nuvem-painel',
      cab,
      h('div.nuvem-tab-wrap.nuvem-tab-cards', tabela('Políticas de nuvem', ['Prefixo', 'Destino', 'Modo', 'Critério', 'Estado', 'Ações'], linhas)),
    );
  }

  secaoTrabalhos(d) {
    const trabs = lista(d.trabalhos);
    const linhas = trabs.map((t) => h('tr', { 'data-nuvem-trabalho': txt(t.id) },
      h('td', { 'data-label': 'Tipo' }, h('span.selo', txt(t.tipo))),
      h('td.nuvem-td-princ', { 'data-label': 'Caminho' }, h('span.nuvem-caminho', seguro(t.caminho_rel || '—'))),
      h('td', { 'data-label': 'Estado', 'data-nuvem-job-estado': txt(t.estado) }, seloEstado(t.estado === 'concluido' ? 'ok' : t.estado === 'rodando' ? 'publicando' : t.estado)),
      h('td.num', { 'data-label': 'Bytes' }, bytesCurto(t.bytes_feitos)),
      h('td', { 'data-label': 'Quando' }, quando(t.criado_em)),
      h('td', { 'data-label': 'Observação' }, (t.motivo_erro || t.erro) ? h('span.apoio', seguro(t.motivo_erro || t.erro)) : h('span.apoio', '—')),
    ));
    return h('div.nuvem-painel',
      cabSecao(
        'Fila e histórico de transferências',
        'Acompanhe envios, arquivamentos, hidratações e indexações recentes desta área.',
        botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => this.rec.carregar(true)),
      ),
      h('div.nuvem-tab-wrap.nuvem-tab-cards', tabela('Transferências de nuvem', ['Tipo', 'Caminho', 'Estado', 'Bytes', 'Quando', 'Observação'], linhas)),
    );
  }

  dialogoDestino() {
    const inpNome = h('input.campo', { type: 'text', placeholder: 'R2 vídeos da área', autocomplete: 'off', 'data-campo': 'dest-nome' });
    const selProv = seletor('Provedor', PROVEDORES_NUVEM, 'r2', { 'data-campo': 'dest-provedor' });
    const inpCofre = h('input.campo.mono', { type: 'text', placeholder: 'cofre://R2_ARQUIVO', autocomplete: 'off', 'data-campo': 'dest-cofre' });
    const btAbrirChaves = botao('Abrir Chaves', { classe: 'fantasma pequeno' }, () => this.aoIrChaves(''));

    // Campos por provedor
    const inpAcc = h('input.campo.mono', { type: 'text', placeholder: 'account_id da Cloudflare' });
    const inpBucket = h('input.campo.mono', { type: 'text', placeholder: 'meu-bucket' });
    const inpPrefR2 = h('input.campo.mono', { type: 'text', placeholder: 'opcional: videos/' });
    const inpPastaGd = h('input.campo.mono', { type: 'text', placeholder: 'ID da pasta raiz no Google Drive' });
    const inpDriveComp = h('input.campo.mono', { type: 'text', placeholder: 'opcional: ID de Shared Drive' });
    const selAuthGd = seletor('Autenticação Google Drive', [['service_account', 'Service Account (JSON no Cofre)'], ['oauth2_refresh', 'OAuth2 Refresh Token (JSON no Cofre)']], 'service_account');
    const inpDonoGh = h('input.campo.mono', { type: 'text', placeholder: 'usuario-ou-org' });
    const inpRepoGh = h('input.campo.mono', { type: 'text', placeholder: 'repositorio' });
    const inpBranchGh = h('input.campo.mono', { type: 'text', value: 'main' });
    const inpPrefGh = h('input.campo.mono', { type: 'text', placeholder: 'opcional: docs/' });

    const boxCampos = h('div.nuvem-campos-prov');
    const atualizarCampos = () => {
      const p = selProv.value;
      if (p === 'r2') {
        limpar(boxCampos,
          h('p.nuvem-ajuda', 'Guarde no Cofre um JSON {"access_key_id":"…","secret_access_key":"…"} e informe cofre://<nome> abaixo.'),
          h('label.rotulo', 'Account ID (Cloudflare)', inpAcc),
          h('label.rotulo', 'Bucket', inpBucket),
          h('label.rotulo', 'Prefixo (opcional)', inpPrefR2),
        );
      } else if (p === 'google_drive') {
        limpar(boxCampos,
          h('p.nuvem-ajuda', 'Guarde no Cofre o JSON da Service Account (ou OAuth2 refresh) e compartilhe a pasta com ela.'),
          h('label.rotulo', 'Modo de autenticação', selAuthGd),
          h('label.rotulo', 'ID da pasta raiz', inpPastaGd),
          h('label.rotulo', 'ID do Drive Compartilhado (opcional)', inpDriveComp),
        );
      } else {
        limpar(boxCampos,
          h('p.nuvem-ajuda', 'Guarde no Cofre um Personal Access Token (PAT) fino com permissão de conteúdo no repositório.'),
          h('label.rotulo', 'Dono / Organização', inpDonoGh),
          h('label.rotulo', 'Repositório', inpRepoGh),
          h('label.rotulo', 'Branch', inpBranchGh),
          h('label.rotulo', 'Prefixo (opcional)', inpPrefGh),
        );
      }
    };
    selProv.addEventListener('change', atualizarCampos);
    atualizarCampos();

    dialogoForm({
      titulo: 'Novo destino de nuvem',
      rotuloOk: 'Salvar destino',
      corpo: [
        h('label.rotulo', 'Nome do destino', inpNome),
        h('label.rotulo', 'Provedor', selProv),
        h('div.rotulo', 'Chave no Cofre (cofre://nome)', h('div.nuvem-cofre-linha', inpCofre, btAbrirChaves)),
        boxCampos,
      ],
      enviar: async () => {
        const nome = inpNome.value.trim();
        const cofreRef = inpCofre.value.trim();
        const provedor = selProv.value;
        if (!nome) throw 'Informe o nome do destino.';
        if (!cofreRef.startsWith('cofre://')) throw 'A referência do segredo deve começar com cofre://';
        let config;
        if (provedor === 'r2') {
          config = {
            account_id: inpAcc.value.trim(),
            bucket: inpBucket.value.trim(),
            prefixo: inpPrefR2.value.trim(),
          };
        } else if (provedor === 'google_drive') {
          config = {
            pasta_raiz_id: inpPastaGd.value.trim(),
            drive_compartilhado_id: inpDriveComp.value.trim() || null,
            modo_auth: selAuthGd.value,
          };
        } else {
          config = {
            owner: inpDonoGh.value.trim(),
            repo: inpRepoGh.value.trim(),
            ramo: inpBranchGh.value.trim() || 'main',
            prefixo: inpPrefGh.value.trim(),
          };
        }
        const prov = await obterDesafio('admin_nivel3', {
          acao_codigo: 'nuvem.destino.salvar',
          alvo: { nome, provedor, area_id: null, somente_leitura: false },
        });
        if (!prov) return false;
        await mudar('POST', '/api/v1/nuvem/destinos', {
          nome,
          provedor,
          area_id: null,
          somente_leitura: false,
          cofre_ref: cofreRef,
          config,
          ativo: true,
          desafio_id: prov.desafio_id,
        });
        avisar('Destino de nuvem salvo.');
        await this.rec.carregar(true);
        return true;
      },
    });
  }

  async removerDestino(dest) {
    const ok = await confirmarDestrutivo({
      titulo: 'Remover destino de nuvem',
      texto: `Remover "${txt(dest.nome)}"? Só é permitido quando não há vínculos ativos apontando para ele.`,
      rotuloOk: 'Remover destino',
      digitar: txt(dest.nome),
    });
    if (!ok) return;
    try {
      const prov = await obterDesafio('admin_nivel3', {
        acao_codigo: 'nuvem.destino.remover',
        alvo: { id: dest.id },
      });
      if (!prov) return;
      await mudar('DELETE', `/api/v1/nuvem/destinos/${enc(dest.id)}`, { desafio_id: prov.desafio_id });
      avisar('Destino removido.');
      this.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  dialogoIndexar(d, destinoInicial = '') {
    const dests = lista(d.destinos).filter((x) => destinoIndexavelNaArea(x, d.area));
    if (!dests.length) {
      avisar('Cadastre um destino R2 ou Google Drive ativo para esta área para indexar arquivos remotos.', true);
      return;
    }
    const inicial = dests.some((x) => txt(x.id) === destinoInicial) ? destinoInicial : txt(dests[0].id);
    const selDest = seletor(
      'Destino',
      dests.map((x) => [txt(x.id), `${txt(x.nome)} (${rotuloProvedor(x.provedor)})`]),
      inicial,
    );
    const inpPref = h('input.campo.mono', { type: 'text', placeholder: 'opcional: conteudo/videos' });
    dialogoForm({
      titulo: 'Indexar pasta remota existente',
      rotuloOk: 'Indexar agora',
      corpo: [
        h('p.nuvem-ajuda', 'Lê a lista de arquivos já existentes no destino e cria vínculos somente na nuvem nesta área sem baixar tudo pro disco.'),
        h('label.rotulo', 'Destino', selDest),
        h('label.rotulo', 'Prefixo de pasta (opcional)', inpPref),
      ],
      enviar: async () => {
        const { dados } = await mudar('POST', `/api/v1/areas/${enc(d.area)}/nuvem/indexar`, {
          destino_id: selDest.value,
          prefixo: inpPref.value.trim(),
        });
        const res = obj(dados && dados.resumo);
        avisar(`Indexação concluída: ${Number(res.vinculados) || 0} vinculado(s) (${Number(res.total_encontrados) || 0} encontrado(s), ${Number(res.ignorados_ja_locais) || 0} já local(is)).`);
        await this.rec.carregar(true);
        return true;
      },
    });
  }

  dialogoPolitica(d) {
    const dests = lista(d.destinos).filter((x) => destinoGravavelNaArea(x, d.area));
    if (!dests.length) {
      avisar('Nenhum destino de nuvem ativo e gravável disponível para esta área.', true);
      return;
    }
    const selDest = seletor('Destino', dests.map((x) => [txt(x.id), `${txt(x.nome)} (${rotuloProvedor(x.provedor)})`]), txt(dests[0].id));
    const inpPref = h('input.campo.mono', { type: 'text', placeholder: 'ex.: conteudo/videos' });
    const selModo = seletor('Modo', [['copiar', 'Copiar (manter local + nuvem)'], ['descarregar', 'Arquivar (enviar e liberar disco local)']], 'copiar');
    const inpDias = h('input.campo', { type: 'number', min: '0', max: '3650', value: '7' });
    const inpMb = h('input.campo', { type: 'number', min: '0', max: '100000', value: '20' });
    const chkHab = h('input', { type: 'checkbox', checked: true });

    dialogoForm({
      titulo: 'Nova política automática de nuvem',
      rotuloOk: 'Salvar política',
      corpo: [
        h('label.rotulo', 'Destino', selDest),
        h('label.rotulo', 'Prefixo da pasta na área', inpPref),
        h('label.rotulo', 'Modo de ação', selModo),
        h('label.rotulo', 'Dias sem modificação antes de rodar', inpDias),
        h('label.rotulo', 'Tamanho mínimo (MB)', inpMb),
        h('label.nuvem-chk-linha', chkHab, h('span', 'Ativar política imediatamente')),
      ],
      enviar: async () => {
        const prefixo = inpPref.value.trim();
        const prov = await obterDesafio('admin_nivel3', {
          acao_codigo: 'nuvem.politica.salvar',
          alvo: {
            area: d.area,
            prefixo_caminho: prefixo,
            destino_id: selDest.value,
            modo: selModo.value,
            habilitada: chkHab.checked,
          },
        });
        if (!prov) return false;
        await mudar('POST', `/api/v1/areas/${enc(d.area)}/nuvem/politicas`, {
          destino_id: selDest.value,
          prefixo_caminho: prefixo,
          modo: selModo.value,
          dias_inativo: Math.max(0, Number(inpDias.value) || 0),
          tamanho_min_bytes: Math.max(0, Math.round((Number(inpMb.value) || 0) * 1024 * 1024)),
          habilitada: chkHab.checked,
          pausada: false,
          desafio_id: prov.desafio_id,
        });
        avisar('Política automática salva.');
        await this.rec.carregar(true);
        return true;
      },
    });
  }

  async alternarPausaPolitica(area, p) {
    try {
      const prov = await obterDesafio('admin_nivel3', {
        acao_codigo: 'nuvem.politica.salvar',
        alvo: {
          area,
          prefixo_caminho: p.prefixo_caminho,
          destino_id: p.destino_id,
          modo: p.modo,
          habilitada: !!p.habilitada,
        },
      });
      if (!prov) return;
      await mudar('POST', `/api/v1/areas/${enc(area)}/nuvem/politicas`, {
        id: p.id,
        destino_id: p.destino_id,
        prefixo_caminho: p.prefixo_caminho,
        modo: p.modo,
        dias_inativo: p.dias_inativo,
        tamanho_min_bytes: p.tamanho_min_bytes,
        habilitada: p.habilitada,
        pausada: !p.pausada,
        desafio_id: prov.desafio_id,
      });
      avisar(p.pausada ? 'Política retomada.' : 'Política pausada.');
      this.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  async removerPolitica(area, p) {
    const ok = await confirmarDestrutivo({
      titulo: 'Remover política automática',
      texto: `Remover a política de "${txt(p.prefixo_caminho || 'toda a área')}"?`,
      rotuloOk: 'Remover',
    });
    if (!ok) return;
    try {
      const prov = await obterDesafio('admin_nivel3', {
        acao_codigo: 'nuvem.politica.remover',
        alvo: { area, id: p.id },
      });
      if (!prov) return;
      await mudar('DELETE', `/api/v1/areas/${enc(area)}/nuvem/politicas/${enc(p.id)}`, { desafio_id: prov.desafio_id });
      avisar('Política removida.');
      this.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }
}
