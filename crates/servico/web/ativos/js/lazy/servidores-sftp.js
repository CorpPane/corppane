// Navegador SFTP remoto: listar, ler com M-73, baixar (ponte nativa/web) e enviar com <progress> e N3
// (CADERNO-TELA-SERVIDORES v1.1 W-150). Sem HTML cru, sem estilo inline.

import { h, botao, limpar, icone } from '../dom.js';
import { revelarEm } from '../revelar.js';
import { ehSoApps, souAdmin } from '../estado.js';
import { ErroApi, mensagemAmigavel } from '../api.js';
import { confirmar, avisar } from '../dialogos.js';
import { txt, bytes, dataHora } from '../util.js';
import {
  apiServidores, storeServidores, ROTULO_AMBIENTE,
  ambienteCritico, servidorBloqueado, revelarSpan, revelarTexto, garantirCssServidores,
  ponteNativa, copiarTextoSeguro,
} from './servidores-api.js';
import { tipoDeMidia } from './visualizador.js';
import { montarBlocoCodigo } from './realce-codigo.js';

const ORDENADOR_PT = new Intl.Collator('pt-BR', { numeric: true, sensitivity: 'base' });

function juntarCaminho(base, nome) {
  const b = txt(base, '/').replace(/\/+$/, '');
  const n = txt(nome).replace(/^\/+/, '');
  return `${b || ''}/${n}`.replace(/\/+/g, '/');
}

function pastaPai(caminho) {
  const limpo = txt(caminho, '/').replace(/\/+$/, '');
  if (!limpo || limpo === '/') return '/';
  const i = limpo.lastIndexOf('/');
  return i <= 0 ? '/' : limpo.slice(0, i);
}

/** Monta aba de Navegador SFTP no palco (W-150). */
export function montarNavegadorSftp(el, deps = {}) {
  const srv = deps.servidor || {};
  const apiSrv = deps.api || apiServidores;
  const store = deps.store || storeServidores;
  if (ehSoApps()) {
    limpar(el, h('div.faixa.erro', { role: 'alert' }, 'Navegador SFTP indisponível no escopo somente aplicativos (403).'));
    return { async carregar() {}, async ler() {}, baixar() {}, async enviar() {}, destruir() {} };
  }
  garantirCssServidores();

  let caminhoAtual = txt(deps.caminhoInicial || srv.pasta_padrao, '/');
  let filtro = '';
  let itensAtuais = [];
  let cursorAtual = '';
  let bloqueado = servidorBloqueado(srv.estado_conexao);

  const niv = srv.permissao_efetiva || (souAdmin() ? 'operar' : 'nenhum');
  const podeEscrever = niv === 'operar' || niv === 'operar_com_aprovacao';

  const migalhasEl = h('nav.srv-sftp-migalhas', { 'aria-label': 'Caminho remoto' });
  const faixaStatus = h('div.faixa.erro', { hidden: true, role: 'alert' });
  const rotuloProg = h('span.apoio', 'Enviando arquivo via SFTP…');
  const progBar = h('progress.srv-prog', { 'aria-label': 'Progresso de envio SFTP' });
  const boxProgresso = h('div.srv-tel-item', { hidden: true }, rotuloProg, progBar);
  const boxTabela = h('div.srv-wrap');
  const boxLeitor = h('div.srv-sftp-leitor', { hidden: true });

  const inFiltro = h('input', {
    type: 'search',
    placeholder: 'Filtrar nesta pasta…',
    'aria-label': 'Filtrar arquivos na pasta atual',
    on: { input: () => { filtro = txt(inFiltro.value).trim().toLowerCase(); desenharLista(); } },
  });

  const inArquivo = h('input', {
    type: 'file',
    hidden: true,
    on: {
      change: () => {
        const f = inArquivo.files && inArquivo.files[0];
        inArquivo.value = '';
        if (f) enviar(f);
      },
    },
  });

  function desenharMigalhas() {
    const partes = caminhoAtual.split('/').filter(Boolean);
    const nos = [botao('/', { classe: 'fantasma pequeno mono' }, () => carregar('/'))];
    let acum = '';
    for (const p of partes) {
      acum += `/${p}`;
      const destino = acum;
      nos.push(h('span.apoio', '/'));
      const b = h('button.botao.fantasma.pequeno.mono', { type: 'button', on: { click: () => carregar(destino) } });
      revelarEm(b, p);
      nos.push(b);
    }
    limpar(migalhasEl, ...nos);
  }

  function baixar(caminhoRemoto, nomeArquivo) {
    if (bloqueado) {
      avisar('Download bloqueado neste estado do servidor.', true);
      return;
    }
    const rota = apiSrv.urlBaixarArquivo(srv.id, caminhoRemoto);
    const n = ponteNativa();
    if (n && n.arquivos && typeof n.arquivos.baixarRota === 'function') {
      // R1-4: falha da ponte avisa a pessoa; canal travado (R5-2) pede para recarregar o app.
      const falhou = (e) => avisar(e && e.message === 'ponte_travada_recarregue'
        ? 'O app perdeu a conversa com o aparelho. Recarregue o app e tente de novo.'
        : 'Não foi possível baixar o arquivo.', true);
      try {
        const r = n.arquivos.baixarRota({ rota, nome: txt(nomeArquivo || caminhoRemoto.split('/').pop(), 'arquivo') });
        if (r && typeof r.then === 'function') r.then(null, falhou);
      } catch (e) {
        falhou(e);
      }
      return;
    }
    const a = h('a', { href: rota, download: txt(nomeArquivo || ''), rel: 'noopener' });
    document.body.append(a);
    if (typeof a.click === 'function') a.click();
    a.remove();
  }

  /** Foto, vídeo e áudio do servidor remoto: o servidor entrega por faixa, sem trazer o arquivo todo. */
  const ehMidiaRemota = (nome) => ['imagem', 'video', 'audio'].includes(tipoDeMidia(nome));
  async function ver(itens, item) {
    if (bloqueado) {
      avisar('Visualização bloqueada neste estado do servidor.', true);
      return;
    }
    const lista = itens.filter((x) => x.tipo !== 'pasta' && x.tipo !== 'diretorio' && ehMidiaRemota(x.nome));
    const { abrirVisualizador } = await import('./visualizador.js');
    abrirVisualizador(lista.map((x) => {
      const cam = x.caminho || juntarCaminho(caminhoAtual, x.nome);
      return {
        nome: txt(x.nome),
        tamanho: Number(x.tamanho) || 0,
        detalhe: txt(srv.nome),
        // `ver=1`: o servidor confere a assinatura e devolve o tipo de mídia (ou binário para baixar).
        url: `${apiSrv.urlBaixarArquivo(srv.id, cam)}&ver=1`,
        urlMini: null,
        baixar: () => baixar(cam, x.nome),
      };
    }), Math.max(0, lista.indexOf(item)));
  }

  async function ler(item) {
    if (bloqueado) return;
    const cam = item.caminho || juntarCaminho(caminhoAtual, item.nome);
    boxLeitor.hidden = false;
    limpar(boxLeitor, h('p.apoio', 'Carregando conteúdo…'), h('progress.srv-prog', { 'aria-label': 'Lendo arquivo remoto' }));
    try {
      const { dados } = await apiSrv.lerArquivo(srv.id, { caminho: cam });
      const cab = h('div.srv-cab',
        revelarSpan('mono', cam),
        h('div.srv-card-acoes',
          botao('Copiar caminho', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
            const ok = await copiarTextoSeguro(cam);
            avisar(ok ? 'Caminho copiado.' : 'Não foi possível copiar.', !ok);
          }),
          deps.aoAnalisarComAgente
            ? botao('Analisar com agente', { classe: 'fantasma pequeno', icone: 'conversas' }, () => {
              // Apenas rascunho — nunca dispara envio automático
              deps.aoAnalisarComAgente({ servidor_id: srv.id, servidor_nome: srv.nome, caminho: cam, somente_rascunho: true });
            })
            : null,
          botao('Baixar', { classe: 'fantasma pequeno', icone: 'baixar' }, () => baixar(cam, item.nome)),
          botao('Fechar', { classe: 'fantasma pequeno', icone: 'fechar' }, () => { boxLeitor.hidden = true; limpar(boxLeitor); }),
        ),
      );
      const bloco = montarBlocoCodigo(txt(dados.conteudo), {
        caminho: cam,
        mostrarLinhas: true,
        tabindex: 0,
      });
      limpar(boxLeitor, cab, bloco.el);
    } catch (e) {
      let msgErro = mensagemAmigavel(e);
      let oferecerBaixar = false;
      if (e instanceof ErroApi && e.status === 415) {
        msgErro = 'Arquivo binário (415) — visualização textual indisponível.';
        oferecerBaixar = true;
      } else if (e instanceof ErroApi && e.status === 413) {
        msgErro = 'Arquivo excede o limite de visualização inline (413).';
        oferecerBaixar = true;
      } else if (e instanceof ErroApi && e.status === 403) {
        msgErro = 'Leitura bloqueada pela política de arquivos sensíveis ou symlink fora da pasta permitida (403).';
      }
      limpar(boxLeitor,
        h('div.faixa.erro', { role: 'alert' }, msgErro),
        h('div.srv-card-acoes',
          oferecerBaixar ? botao('Baixar arquivo', { classe: 'fantasma pequeno', icone: 'baixar' }, () => baixar(cam, item.nome)) : null,
          botao('Fechar', { classe: 'fantasma pequeno' }, () => { boxLeitor.hidden = true; limpar(boxLeitor); }),
        ),
      );
    }
  }

  function resetarProgresso() {
    progBar.removeAttribute('value');
    progBar.removeAttribute('max');
    rotuloProg.textContent = 'Enviando arquivo via SFTP…';
  }

  async function enviar(arquivo, sobrescrever = false) {
    if (bloqueado || !podeEscrever || !arquivo) return;
    const nome = txt(arquivo.name, 'arquivo');
    const destino = juntarCaminho(caminhoAtual, nome);
    if (!sobrescrever && itensAtuais.some((x) => x.nome === nome)) {
      const ok = await confirmar({
        titulo: 'Sobrescrever arquivo remoto?',
        texto: `O arquivo "${revelarTexto(nome)}" já existe em ${revelarTexto(caminhoAtual)}. Deseja sobrescrever?`,
        rotuloOk: 'Sobrescrever',
        perigo: true,
      });
      if (!ok) return;
      sobrescrever = true;
    }

    faixaStatus.hidden = true;
    resetarProgresso();
    boxProgresso.hidden = false;
    try {
      await apiSrv.enviarArquivo(srv.id, {
        caminho: destino,
        sobrescrever,
        arquivo,
        nivel3: ambienteCritico(srv.ambiente),
        aoProgresso: ({ carregado, total, computavel }) => {
          if (computavel && total > 0) {
            progBar.max = total;
            progBar.value = Math.min(total, carregado);
            rotuloProg.textContent = `Enviando… ${Math.round((Math.min(total, carregado) / total) * 100)}%`;
          }
        },
      });
      avisar(`Arquivo "${revelarTexto(nome)}" enviado.`);
      await carregar(caminhoAtual);
    } catch (e) {
      if (e instanceof ErroApi && e.status === 409 && e.codigo === 'servidor.arquivo_ja_existe' && !sobrescrever) {
        boxProgresso.hidden = true;
        const ok = await confirmar({
          titulo: 'Arquivo já existe no servidor (409)',
          texto: `Confirmar sobrescrita de ${revelarTexto(destino)}?`,
          rotuloOk: 'Sobrescrever',
          perigo: true,
        });
        if (ok) return enviar(arquivo, true);
        return;
      }
      faixaStatus.hidden = false;
      faixaStatus.textContent = mensagemAmigavel(e);
    } finally {
      boxProgresso.hidden = true;
      resetarProgresso();
    }
  }

  function desenharLista() {
    desenharMigalhas();
    const filtrados = itensAtuais
      .filter((it) => !filtro || txt(it.nome).toLowerCase().includes(filtro))
      .sort((a, b) => {
        const da = a.tipo === 'diretorio' ? 0 : 1;
        const db = b.tipo === 'diretorio' ? 0 : 1;
        if (da !== db) return da - db;
        return ORDENADOR_PT.compare(txt(a.nome), txt(b.nome));
      });

    if (!filtrados.length) {
      limpar(boxTabela, h('p.apoio', 'Nenhum arquivo ou pasta nesta localização.'));
      return;
    }

    const linhas = filtrados.map((it) => {
      const ehPasta = it.tipo === 'diretorio';
      const ehLink = it.tipo === 'link' || it.eh_symlink === true;
      const cam = it.caminho || juntarCaminho(caminhoAtual, it.nome);

      const celNome = ehPasta
        ? h('button.botao.fantasma.pequeno', { type: 'button', on: { click: () => carregar(cam) } }, icone('pasta'), revelarSpan('', it.nome))
        : h('span.srv-card-meta',
          icone(ehLink ? 'link' : 'arquivo'),
          revelarSpan('', it.nome),
          ehLink ? h('span.selo.vez', 'link') : null,
          ehLink && it.destino_link ? h('span.mono.apoio', '→ ', revelarSpan('', it.destino_link)) : null,
        );

      const sec = [
        !ehPasta && ehMidiaRemota(it.nome) ? botao('Ler', { classe: 'fantasma pequeno' }, () => ler(it)) : null,
        !ehPasta ? botao('Baixar', { classe: 'fantasma pequeno', icone: 'baixar' }, () => baixar(cam, it.nome)) : null,
        botao('Copiar caminho', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
          const ok = await copiarTextoSeguro(cam);
          avisar(ok ? 'Caminho remoto copiado.' : 'Não foi possível copiar.', !ok);
        }),
      ].filter(Boolean);
      const acoes = h('div.srv-card-acoes',
        !ehPasta ? (ehMidiaRemota(it.nome)
          ? botao('Ver', { classe: 'fantasma pequeno', 'data-acao': 'sftp-ver' }, () => ver(filtrados, it))
          : botao('Ler', { classe: 'fantasma pequeno' }, () => ler(it))) : null,
        sec.length ? h('details.srv-mais', h('summary', { 'aria-label': 'Mais ações' }, '⋯'), h('div.srv-mais-pop', ...sec)) : null,
      );

      return h('tr',
        h('td', { 'data-col': 'nome' }, celNome),
        h('td.mono', { 'data-col': 'perm' }, txt(it.permissoes, '—')),
        h('td.num', { 'data-col': 'tam' }, ehPasta ? '—' : bytes(Number(it.tamanho || 0))),
        h('td.num', { 'data-col': 'mod' }, it.modificado_em ? dataHora(it.modificado_em) : '—'),
        h('td', { 'data-col': 'acoes' }, acoes),
      );
    });

    const tab = h('table.srv-sftp-tabela',
      h('thead', h('tr', h('th', 'Nome'), h('th', 'Permissões'), h('th', 'Tamanho'), h('th', 'Modificado'), h('th', 'Ações'))),
      h('tbody', ...linhas),
    );
    const btMais = cursorAtual
      ? botao('Carregar mais', { classe: 'fantasma pequeno' }, () => carregar(caminhoAtual, cursorAtual))
      : null;
    limpar(boxTabela, tab, btMais);
  }

  async function carregar(caminho = caminhoAtual, cursor = '') {
    if (bloqueado) {
      faixaStatus.hidden = false;
      faixaStatus.textContent = 'Servidor bloqueado — operações SFTP indisponíveis.';
      return;
    }
    caminhoAtual = txt(caminho, '/');
    faixaStatus.hidden = true;
    if (!cursor) limpar(boxTabela, h('progress.srv-prog', { 'aria-label': 'Listando pasta remota' }));
    try {
      const { dados } = await apiSrv.listarArquivos(srv.id, { caminho: caminhoAtual, cursor });
      const novos = Array.isArray(dados.itens) ? dados.itens : [];
      itensAtuais = cursor ? [...itensAtuais, ...novos] : novos;
      cursorAtual = txt(dados.proximo_cursor);
      desenharLista();
    } catch (e) {
      faixaStatus.hidden = false;
      faixaStatus.textContent = mensagemAmigavel(e);
      limpar(boxTabela);
    }
  }

  const cab = h('div.srv-sftp-cab',
    h('div.srv-card-meta',
      h('span.selo.marca', 'SFTP · ', revelarSpan('', srv.nome || srv.id)),
      srv.ambiente ? h('span', { classe: ambienteCritico(srv.ambiente) ? 'selo srv-amb-prod' : 'selo' }, ROTULO_AMBIENTE[srv.ambiente] || txt(srv.ambiente)) : null,
    ),
    h('div.srv-card-acoes',
      botao('Subir (..)', { classe: 'fantasma pequeno' }, () => carregar(pastaPai(caminhoAtual))),
      inFiltro,
      botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => carregar(caminhoAtual)),
      deps.aoAbrirTerminal
        ? botao('Terminal aqui', { classe: 'fantasma pequeno', icone: 'terminal' }, () => deps.aoAbrirTerminal(srv, { pasta_inicial: caminhoAtual }))
        : null,
      podeEscrever
        ? botao('Enviar arquivo', { classe: 'primario pequeno', icone: 'subir', disabled: bloqueado }, () => {
          if (typeof inArquivo.click === 'function') inArquivo.click();
        })
        : null,
    ),
  );

  const faixaProd = ambienteCritico(srv.ambiente)
    ? h('div.srv-term-faixa-prod', { role: 'status' }, `Atenção: navegador SFTP em ${ROTULO_AMBIENTE[srv.ambiente] || txt(srv.ambiente)} (envio exige Nível 3).`)
    : null;

  const wrap = h('div.srv-sftp-wrap', {
    on: {
      dragover: (e) => { if (!podeEscrever || bloqueado) return; e.preventDefault(); wrap.classList.add('drop-alvo'); },
      dragleave: () => { wrap.classList.remove('drop-alvo'); },
      drop: (e) => {
        wrap.classList.remove('drop-alvo');
        if (!podeEscrever || bloqueado) return;
        e.preventDefault();
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) enviar(f);
      },
    },
  }, cab, faixaProd, migalhasEl, faixaStatus, boxProgresso, inArquivo, boxTabela, boxLeitor);

  limpar(el, wrap);

  const desassinarSeg = store.aoBloquearServidor((ev) => {
    if (ev.motivo === 'sessao_encerrada' || ev.servidor_id === srv.id) {
      bloqueado = true;
      boxLeitor.hidden = true;
      limpar(boxLeitor);
      limpar(boxTabela);
      faixaStatus.hidden = false;
      faixaStatus.textContent = 'Servidor bloqueado por segurança (chave alterada ou sessão encerrada).';
    }
  });

  desenharMigalhas();

  return {
    carregar,
    ler,
    baixar,
    enviar,
    obterCaminho: () => caminhoAtual,
    destruir() { desassinarSeg(); },
  };
}
