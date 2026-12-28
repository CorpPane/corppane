// Modais guiados de Servidores Conectados: Conectar (Nó + SSH 3 etapas), Importar SSH local,
// Permissões (Funcionários + Pessoas), Chave & Host Key / Chave Alterada, Editar e Novo Túnel
// (CADERNO-TELA-SERVIDORES v1.1 W-144..W-147, W-151 + R2-4).

import { h, botao, limpar } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { ehSoApps } from '../estado.js';
import { api, ErroApi, mensagemAmigavel } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt, prazo, dataHora } from '../util.js';
import {
  apiServidores, storeServidores, AMBIENTES, TRANSPORTES, NIVEIS_PERMISSAO, ORIGENS_CHAVE,
  ROTULO_AMBIENTE, ROTULO_TRANSPORTE, ROTULO_PERMISSAO, ROTULO_ORIGEM_CHAVE, ROTULO_TIPO_BIND,
  ambienteCritico, clampTtlTunel, exigeNivel3Cadastro, exigeNivel3Edicao, alteraDestinoHostKey,
  exigeNivel3Permissoes, revelarSpan, revelarTexto, garantirCssServidores, definirTelaSegura, copiarTextoSeguro, chaveDaIntencao,
  podeGerirServidores,
} from './servidores-api.js';

function campo(rotulo, inputEl, dica = '') {
  return h('label.campo',
    h('span', rotulo),
    inputEl,
    dica ? h('small.apoio', dica) : null,
  );
}

/** Ponto de entrada único dos modais de servidores (W-144..W-147, W-151). */
export function abrirModalServidor(tipo, alvo = null, deps = {}) {
  if (ehSoApps()) {
    avisar('Recurso indisponível no escopo somente aplicativos (403).', true);
    return null;
  }
  garantirCssServidores();
  const apiSrv = deps.api || apiServidores;
  const store = deps.store || storeServidores;

  if (tipo === 'conectar') return modalConectar(apiSrv, store, deps);
  if (tipo === 'importar') return modalImportar(apiSrv, store, deps);
  if (tipo === 'permissoes') return modalPermissoes(alvo, apiSrv, deps);
  if (tipo === 'chave' || tipo === 'chave_alterada') return modalChave(alvo, tipo === 'chave_alterada', apiSrv, store, deps);
  if (tipo === 'editar') return modalEditar(alvo, apiSrv, store, deps);
  if (tipo === 'tunel') return modalTunel(alvo, apiSrv, store, deps);
  return null;
}

function modalConectar(apiSrv, store, deps) {
  const apiNos = deps.apiNos || api;
  const admin = podeGerirServidores();
  let aba = deps.abaInicial === 'no' || !admin ? 'no' : 'ssh';
  let telaSeguraAtiva = false;
  let testeAtual = null;

  const setTelaSegura = (v) => {
    if (telaSeguraAtiva === !!v) return;
    telaSeguraAtiva = !!v;
    definirTelaSegura(telaSeguraAtiva);
  };

  // --- Aba 1: Parear Nó do Núcleo (S-12..S-15) ---
  const boxCodNo = h('div.srv-wrap');
  const boxTentNo = h('div.srv-wrap');
  const msgNo = h('p.erro-msg', { hidden: true, role: 'alert' });

  async function carregarTentativasNo() {
    try {
      const { dados } = await apiNos.pareamentos();
      const itens = (dados.pareamentos || []).filter((p) => p.estado === 'aguardando_confirmacao');
      if (!itens.length) {
        limpar(boxTentNo, h('p.apoio', 'Nenhuma tentativa aguardando confirmação.'));
        return;
      }
      limpar(boxTentNo, ...itens.map((p) => h('div.srv-linha-item',
        h('div.srv-card-meta',
          revelarSpan('', p.nome || p.no, 'Nó'),
          h('span.mono', txt(p.impressao_digital)),
        ),
        h('div.srv-card-acoes',
          botao('Confirmar', { classe: 'primario pequeno' }, async () => {
            try {
              await apiNos.confirmarPareamento(p.id, p.impressao_digital);
              avisar('Nó pareado com sucesso.');
              await store.carregarPainel();
              carregarTentativasNo();
            } catch (e) { avisar(mensagemAmigavel(e), true); }
          }),
          botao('Recusar', { classe: 'perigo pequeno' }, async () => {
            try {
              await apiNos.recusarPareamento(p.id);
              carregarTentativasNo();
            } catch (e) { avisar(mensagemAmigavel(e), true); }
          }),
        ),
      )));
    } catch (e) {
      limpar(boxTentNo, h('p.apoio', mensagemAmigavel(e)));
    }
  }

  const btGerarNo = botao('Gerar código de pareamento', { classe: 'primario' }, async () => {
    btGerarNo.disabled = true;
    msgNo.hidden = true;
    try {
      const { dados } = await apiNos.gerarPareamento();
      const cmd = `${txt(dados.executavel, 'nucleo-no')} parear ${txt(dados.endereco, '<endereco>')} ${txt(dados.codigo)}`;
      limpar(boxCodNo,
        h('div.srv-fp-box',
          h('div.srv-cab',
            h('strong.mono', txt(dados.codigo)),
            dados.expira_em ? h('span.num', prazo(dados.expira_em)) : null,
          ),
          h('pre.mono', cmd),
          botao('Copiar comando', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
            const ok = await copiarTextoSeguro(cmd);
            avisar(ok ? 'Comando copiado.' : 'Não foi possível copiar.', !ok);
          }),
        ),
      );
      carregarTentativasNo();
    } catch (e) {
      msgNo.hidden = false;
      msgNo.textContent = mensagemAmigavel(e);
    } finally {
      btGerarNo.disabled = false;
    }
  });

  // : dentro de Conexões o pareamento tem tela própria (tentativas ao vivo, versão, detalhe do nó)
  const painelNo = deps.aoIrParear ? h('div.srv-wrap',
    { role: 'tabpanel' },
    h('p.apoio', 'O pareamento de Nó do Núcleo tem tela própria: código de uso único, tentativas ao vivo e confirmação pela impressão digital.'),
    h('div.srv-card-acoes', botao('Abrir pareamento', { classe: 'primario pequeno', 'data-acao': 'ir-parear' }, () => { if (dlg) dlg.close(); deps.aoIrParear(); })),
  ) : h('div.srv-wrap',
    { role: 'tabpanel' },
    h('p.apoio', 'Gere um código de uso único e execute o comando posicional no nó de destino.'),
    btGerarNo, msgNo, boxCodNo,
    h('strong', 'Tentativas aguardando confirmação'),
    boxTentNo,
  );

  // --- Aba 2: Conectar via SSH (3 etapas, W-145 #2) ---
  const capNoPonte = !!(store.estado.capacidades && store.estado.capacidades.servidor_no_ponte);
  const inNome = h('input', { type: 'text', placeholder: 'vps-prod', required: true });
  const selAmb = h('select', {}, ...AMBIENTES.map((a) => h('option', { value: a, selected: a === 'desenvolvimento' }, ROTULO_AMBIENTE[a])));
  const selTransp = h('select', {}, ...TRANSPORTES.map((t) => {
    const dis = t === 'no_ponte' && !capNoPonte;
    return h('option', { value: t, disabled: dis, 'aria-disabled': dis ? 'true' : undefined },
      dis ? `${ROTULO_TRANSPORTE[t]} (indisponível)` : ROTULO_TRANSPORTE[t]);
  }));
  const inHost = h('input', { type: 'text', placeholder: '198.51.100.10 ou host.exemplo', required: true });
  const inPorta = h('input', { type: 'number', value: '22', min: '1', max: '65535' });
  const inUser = h('input', { type: 'text', placeholder: 'operador', required: true });
  const inPasta = h('input', { type: 'text', placeholder: '/srv/app' });

  const inHostAccess = h('input', { type: 'text', placeholder: 'ssh.exemplo.com' });
  const selCfAccessToken = h('select', {}, h('option', { value: '' }, 'Nenhum (túnel sem Service Token)'));
  const selBastion = h('select', {},
    h('option', { value: '' }, 'Selecione um servidor bastion…'),
    ...(store.estado.servidores_ssh || [])
      .filter((s) => s.estado_conexao !== 'aguardando_host_key' && s.estado_conexao !== 'chave_alterada')
      .map((s) => h('option', { value: s.id }, `${revelarTexto(s.nome, s.id)} (${revelarTexto(s.host)})`)),
  );
  const selNoPonte = h('select', {},
    h('option', { value: '' }, 'Selecione um Nó do Núcleo…'),
    ...(store.estado.nos || []).map((n) => h('option', { value: n.no || n.id }, revelarTexto(n.nome || n.no))),
  );
  const boxCond = h('div.srv-wrap');
  const avisoNoPonte = !capNoPonte
    ? h('p.apoio', { 'data-aviso-no-ponte': '1' }, 'Transporte Via Nó indisponível até a extensão do contrato de fio.')
    : null;

  const chkPrivado = h('input', { type: 'checkbox' });
  const chkLoopback = h('input', { type: 'checkbox' });
  const chkRo = h('input', { type: 'checkbox' });
  const chkAcessoLivre = h('input', { type: 'checkbox' });
  const avisoAmb = h('div.faixa.erro', { hidden: true, role: 'status' },
    'Ambiente de PRODUÇÃO / BANCO: exige confirmação Nível 3 e ativa proteções reforçadas S-24.');
  const avisoRo = h('div.srv-aviso-ro', { hidden: true },
    'Recomendação: para inspeção somente leitura, prefira um usuário OS dedicado sem privilégios.');

  const selOrigem = h('select', {}, ...ORIGENS_CHAVE.map((o) => h('option', { value: o }, ROTULO_ORIGEM_CHAVE[o])));
  const selChaveCofre = h('select', {}, h('option', { value: '' }, 'Carregando chaves do cofre…'));
  const txtChavePriv = h('textarea.srv-segredo-oculto', {
    rows: '4',
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: 'Cole a chave privada OpenSSH (gravada direto no cofre e limpa do formulário)…',
  });
  let chaveMascarada = true;
  const btMascaraChave = botao('Mostrar chave', { classe: 'fantasma pequeno', 'data-acao': 'mascarar-chave' }, () => {
    chaveMascarada = !chaveMascarada;
    txtChavePriv.classList.toggle('srv-segredo-oculto', chaveMascarada);
    btMascaraChave.textContent = chaveMascarada ? 'Mostrar chave' : 'Ocultar chave';
  });
  const inPassphrase = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'Frase secreta opcional' });
  const boxCred = h('div.srv-wrap');
  const boxPubGerada = h('div.srv-wrap');

  const boxTeste = h('div.srv-wrap');
  const chkTofu = h('input', { type: 'checkbox' });
  const msgSsh = h('p.erro-msg', { hidden: true, role: 'alert' });

  function atualizarCondicionais() {
    const t = selTransp.value;
    if (t === 'cloudflared_access') {
      carregarChavesCofre();
      limpar(boxCond,
        campo('Hostname Access (FQDN)', inHostAccess),
        campo(
          'Service Token Cloudflare Access no cofre (opcional)',
          selCfAccessToken,
          'Segredo local (time/restrito) em JSON {"client_id":"...","client_secret":"..."}. Vazio para túneis sem Access.',
        ),
      );
    } else if (t === 'proxy_jump') limpar(boxCond, campo('Servidor bastion', selBastion));
    else if (t === 'no_ponte') limpar(boxCond, campo('Nó intermediário', selNoPonte));
    else limpar(boxCond);

    avisoAmb.hidden = !ambienteCritico(selAmb.value);
    avisoRo.hidden = !!chkRo.checked && txt(inUser.value).trim() !== 'root';
  }

  let chavesCarregadas = false;
  async function carregarChavesCofre() {
    if (chavesCarregadas) return;
    chavesCarregadas = true;
    try {
      const { dados } = await apiSrv.listarChavesCofre();
      const elegiveis = (dados.chaves || []).filter((c) => c && c.tipo_valor === 'secreto_local');
      const opcoes = (vazio) => [
        h('option', { value: '' }, vazio),
        ...elegiveis.map((c) => h('option', { value: c.id }, `${revelarTexto(c.nome, c.id)} ${c.sufixo ? `(${revelarTexto(c.sufixo)})` : ''}`)),
      ];
      limpar(selChaveCofre, ...opcoes(elegiveis.length ? 'Escolha uma chave do cofre…' : 'Nenhuma chave secreto_local elegível'));
      limpar(selCfAccessToken, ...opcoes('Nenhum (túnel sem Service Token)'));
    } catch (e) {
      limpar(selChaveCofre, h('option', { value: '' }, mensagemAmigavel(e)));
      limpar(selCfAccessToken, h('option', { value: '' }, mensagemAmigavel(e)));
    }
  }

  function atualizarCredencial() {
    const o = selOrigem.value;
    if (o !== 'importada_cofre') {
      txtChavePriv.value = '';
      inPassphrase.value = '';
    }
    setTelaSegura(o === 'importada_cofre');
    if (o === 'gerada_cofre') {
      limpar(boxCred, h('p.apoio', 'O servidor gera o par Ed25519 direto no cofre cifrado e devolve apenas a chave pública para ~/.ssh/authorized_keys (0600).'));
    } else if (o === 'cofre_existente') {
      carregarChavesCofre();
      limpar(boxCred, campo('Chave SSH no cofre (secreto_local)', selChaveCofre));
    } else {
      limpar(boxCred,
        h('div.faixa.vez', 'Importar chave privada exige Nível 3 e ativa proteção de tela segura.'),
        campo('Chave privada (PEM / OpenSSH)', txtChavePriv),
        btMascaraChave,
        campo('Frase secreta (opcional)', inPassphrase),
      );
    }
  }

  function montarPayload() {
    const payload = {
      nome: txt(inNome.value).trim(),
      ambiente: selAmb.value,
      transporte: selTransp.value,
      host: txt(inHost.value).trim(),
      porta: Number(inPorta.value) || 22,
      usuario_remoto: txt(inUser.value).trim(),
      usuario_restrito_ro: !!chkRo.checked,
      permitir_destino_privado: !!chkPrivado.checked,
      permitir_loopback: !!chkLoopback.checked,
      acesso_livre_agentes: !!chkAcessoLivre.checked,
      origem_chave: selOrigem.value,
    };
    const pasta = txt(inPasta.value).trim();
    if (pasta) payload.pasta_padrao = pasta;
    if (payload.transporte === 'cloudflared_access') {
      payload.hostname_access = txt(inHostAccess.value).trim();
      if (selCfAccessToken.value) payload.cf_access_token_cofre_id = selCfAccessToken.value;
    }
    if (payload.transporte === 'proxy_jump') payload.bastion_id = selBastion.value;
    if (payload.transporte === 'no_ponte') payload.no_ponte_id = selNoPonte.value;
    if (payload.origem_chave === 'cofre_existente') payload.chave_id = selChaveCofre.value;
    if (payload.origem_chave === 'importada_cofre') {
      payload.chave_privada = txtChavePriv.value;
      if (inPassphrase.value) payload.passphrase = inPassphrase.value;
    }
    return payload;
  }

  function limparSegredosFormulario() {
    txtChavePriv.value = '';
    inPassphrase.value = '';
    setTelaSegura(false);
  }

  const chaveTeste = chaveDaIntencao();
  const chaveCadastro = chaveDaIntencao();
  const btTestar = botao('Testar e obter chave do servidor', { classe: 'fantasma' }, async () => {
    msgSsh.hidden = true;
    btTestar.disabled = true;
    try {
      const p = montarPayload();
      const corpoTeste = {
        transporte: p.transporte,
        host: p.host,
        porta: p.porta,
        usuario_remoto: p.usuario_remoto || undefined,
        bastion_id: p.bastion_id || undefined,
        no_ponte_id: p.no_ponte_id || undefined,
        hostname_access: p.hostname_access || undefined,
        cf_access_token_cofre_id: p.cf_access_token_cofre_id || undefined,
        permitir_destino_privado: p.permitir_destino_privado,
        permitir_loopback: p.permitir_loopback,
      };
      const { dados } = await apiSrv.testarChave(corpoTeste, {
        nivel3: !!(p.permitir_destino_privado || p.permitir_loopback || p.cf_access_token_cofre_id),
        chave: await chaveTeste(corpoTeste),
      });
      chaveTeste.renovar(); // leitura: o próximo teste busca de novo, não a resposta guardada
      testeAtual = dados;
      limpar(boxTeste, h('div.srv-fp-box',
        h('div.srv-card-meta',
          h('strong', txt(dados.algoritmo, 'ssh-ed25519')),
          dados.tipo_chave ? h('span.selo', txt(dados.tipo_chave)) : null,
          dados.rtt_ms !== undefined ? h('span.srv-rtt', `${Math.round(Number(dados.rtt_ms))} ms`) : null,
        ),
        revelarSpan('mono', dados.impressao_digital_sha256),
        h('small.apoio', 'Confira fora de banda: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'),
      ));
    } catch (e) {
      msgSsh.hidden = false;
      msgSsh.textContent = e instanceof ErroApi && e.status === 501
        ? 'Transporte Via Nó ainda indisponível neste servidor (501).'
        : mensagemAmigavel(e);
    } finally {
      btTestar.disabled = false;
    }
  });

  let dlg;
  async function salvarServidor(confirmarPin) {
    msgSsh.hidden = true;
    const payload = montarPayload();
    if (!payload.nome || !payload.host || !payload.usuario_remoto) {
      msgSsh.hidden = false;
      msgSsh.textContent = 'Preencha nome, host e usuário remoto.';
      return;
    }
    if (confirmarPin && (!testeAtual || !testeAtual.impressao_digital_sha256 || !chkTofu.checked)) {
      msgSsh.hidden = false;
      msgSsh.textContent = 'Teste a conexão e marque a confirmação da impressão digital SHA-256 antes de confirmar.';
      return;
    }
    btSalvarPin.disabled = true;
    btSalvarPend.disabled = true;
    try {
      // Fluxo limpo em 2 passos: Passo 1 cria em aguardando_host_key (sem pin inline)
      const { dados } = await apiSrv.criar(payload, { nivel3: exigeNivel3Cadastro(payload), chave: await chaveCadastro(payload) });
      limparSegredosFormulario();
      const srvCriado = dados.servidor || {};
      const pub = dados.chave_publica_openssh || srvCriado.chave_publica_openssh;
      if (pub) {
        limpar(boxPubGerada, h('div.srv-fp-box',
          h('strong', 'Chave pública gerada (instale em ~/.ssh/authorized_keys com permissão 0600):'),
          h('pre.mono', txt(pub)),
          botao('Copiar chave pública', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
            const ok = await copiarTextoSeguro(pub);
            avisar(ok ? 'Chave pública copiada.' : 'Não foi possível copiar.', !ok);
          }),
        ));
      }
      if (confirmarPin && srvCriado.id) {
        // Passo 2: pin TOFU explícito
        await apiSrv.confirmarChave(srvCriado.id, {
          impressao_digital_sha256: testeAtual.impressao_digital_sha256,
          algoritmo: testeAtual.algoritmo,
        });
        avisar('Servidor conectado e impressão digital confirmada.');
        await store.carregarPainel();
        if (!pub) dlg.close();
      } else {
        avisar('Servidor salvo em aguardando_host_key. Confirme a impressão digital antes de operar.');
        await store.carregarPainel();
        if (!pub) dlg.close();
      }
    } catch (e) {
      limparSegredosFormulario();
      msgSsh.hidden = false;
      if (e instanceof ErroApi && e.status === 409 && e.codigo === 'servidor.chave_divergente') {
        msgSsh.textContent = 'Impressão digital divergente no servidor (409). Cadastro mantido bloqueado em aguardando_host_key.';
      } else if (e instanceof ErroApi && e.status === 501) {
        msgSsh.textContent = 'Transporte indisponível no contrato atual do servidor (501).';
      } else {
        msgSsh.textContent = mensagemAmigavel(e);
      }
    } finally {
      btSalvarPin.disabled = false;
      btSalvarPend.disabled = false;
    }
  }

  const btSalvarPin = botao('Salvar e confirmar chave', { classe: 'primario' }, () => salvarServidor(true));
  const btSalvarPend = botao('Salvar pendente de verificação', { classe: 'fantasma' }, () => salvarServidor(false));

  selTransp.addEventListener('change', atualizarCondicionais);
  selAmb.addEventListener('change', atualizarCondicionais);
  inUser.addEventListener('input', atualizarCondicionais);
  chkRo.addEventListener('change', atualizarCondicionais);
  selOrigem.addEventListener('change', atualizarCredencial);
  atualizarCondicionais();
  atualizarCredencial();

  const painelSsh = admin
    ? h('div.srv-wrap', { role: 'tabpanel' },
      h('strong', '1. Identificação, ambiente, transporte e segurança'),
      h('div.srv-modal-grade',
        campo('Nome', inNome),
        campo('Ambiente', selAmb),
        campo('Transporte', selTransp),
        campo('Host', inHost),
        campo('Porta', inPorta),
        campo('Usuário remoto', inUser),
        campo('Pasta inicial (opcional)', inPasta),
      ),
      avisoNoPonte, boxCond, avisoAmb,
      h('label.srv-cab', chkPrivado, h('span', 'Permitir destino em rede privada RFC 1918/ULA/CGNAT (Nível 3; metadados de nuvem seguem bloqueados)')),
      h('label.srv-cab', chkLoopback, h('span', 'Permitir destino em loopback (Nível 3)')),
      h('label.srv-cab', chkRo, h('span', 'Usuário remoto dedicado somente leitura sem privilégios')),
      h('label.srv-cab', chkAcessoLivre, h('span', 'Acesso livre para agentes (VPS gerida pelos agentes, sem aprovação por comando; Nível 3)')),
      avisoRo,
      h('strong', '2. Credencial SSH no cofre'),
      campo('Origem da chave', selOrigem),
      boxCred, boxPubGerada,
      h('strong', '3. Testar conexão e confirmar impressão digital SHA-256'),
      btTestar, boxTeste,
      h('label.srv-cab', chkTofu, h('span', 'Confirmo que conferi esta impressão digital SHA-256 (pin TOFU)')),
      msgSsh,
      h('div.srv-card-acoes', btSalvarPin, btSalvarPend),
    )
    : h('div.faixa.vez', { role: 'tabpanel' }, 'Cadastrar conexão SSH exige papel administrador.');

  const corpoTab = h('div.srv-wrap');
  const btTabNo = botao('Parear Nó do Núcleo', { role: 'tab' }, () => { aba = 'no'; setTelaSegura(false); renderAba(); });
  const btTabSsh = botao('Conectar via SSH', { role: 'tab' }, () => { aba = 'ssh'; atualizarCredencial(); renderAba(); });
  const tabs = h('div.srv-filtros', { role: 'tablist' }, btTabNo, btTabSsh);

  function renderAba() {
    btTabNo.setAttribute('aria-selected', String(aba === 'no'));
    btTabSsh.setAttribute('aria-selected', String(aba === 'ssh'));
    btTabNo.className = aba === 'no' ? 'botao primario pequeno' : 'botao fantasma pequeno';
    btTabSsh.className = aba === 'ssh' ? 'botao primario pequeno' : 'botao fantasma pequeno';
    limpar(corpoTab, aba === 'no' ? painelNo : painelSsh);
    if (aba === 'no' && !deps.aoIrParear) carregarTentativasNo();
  }
  renderAba();

  dlg = abrirDialogo({
    titulo: 'Conectar servidor',
    corpo: [tabs, corpoTab],
    rodape: [botao('Fechar', {}, () => dlg.close())],
    aoFechar: () => { limparSegredosFormulario(); },
  });
  return dlg;
}

function modalImportar(apiSrv, store) {
  if (!podeGerirServidores()) {
    avisar('Importar SSH local exige papel administrador.', true);
    return null;
  }
  const inCam = h('input', { type: 'text', placeholder: 'config (ou config.d/equipe.conf)' });
  const boxRes = h('div.srv-wrap');
  const msg = h('p.erro-msg', { hidden: true, role: 'alert' });
  let entradas = [];
  let linhasUi = [];

  const chaveInspecao = chaveDaIntencao();
  const btInspec = botao('Inspecionar ~/.ssh/config (Nível 3)', { classe: 'primario' }, async () => {
    msg.hidden = true;
    btInspec.disabled = true;
    try {
      const caminho_rel = txt(inCam.value).trim() || undefined;
      const { dados } = await apiSrv.importarConfigLocal({ caminho_rel, chave: await chaveInspecao(caminho_rel || '') });
      chaveInspecao.renovar(); // leitura: inspecionar de novo relê o arquivo
      entradas = Array.isArray(dados.entradas) ? dados.entradas : [];
      const desc = Array.isArray(dados.diretivas_descartadas) ? dados.diretivas_descartadas : [];
      linhasUi = [];

      const bannerDesc = desc.length
        ? h('div.faixa.vez', { role: 'status' },
          h('strong', `${desc.length} diretiva(s) descartada(s) pelo saneador: `),
          ...desc.map((d) => h('span.selo',
            revelarSpan('mono', d.diretiva || d.nome),
            ' — ',
            revelarSpan('', d.motivo),
          )),
        )
        : null;

      if (!entradas.length) {
        limpar(boxRes, bannerDesc, h('p.apoio', 'Nenhum host importável encontrado no arquivo.'));
        return;
      }

      const linhas = entradas.map((ent) => {
        const chk = h('input', { type: 'checkbox', checked: true });
        const selAmb = h('select', { 'aria-label': 'Ambiente' },
          ...AMBIENTES.map((a) => h('option', { value: a, selected: a === (ent.ambiente_sugerido || 'outro') }, ROTULO_AMBIENTE[a])),
        );
        const selCh = h('select', { 'aria-label': 'Origem da chave' },
          h('option', { value: 'gerada_cofre', selected: true }, ROTULO_ORIGEM_CHAVE.gerada_cofre),
          h('option', { value: 'cofre_existente' }, ROTULO_ORIGEM_CHAVE.cofre_existente),
        );
        const statusItem = h('span.apoio');
        linhasUi.push({ ent, chk, selAmb, selCh, statusItem });
        return h('div.srv-linha-item',
          h('div.srv-card-meta',
            chk,
            revelarSpan('', ent.apelido || ent.nome || ent.host),
            h('span.mono', `${txt(ent.usuario_remoto)}@${txt(ent.host)}:${txt(ent.porta, '22')}`),
            h('span.selo', ROTULO_TRANSPORTE[ent.transporte] || txt(ent.transporte, 'direto')),
          ),
          h('div.srv-card-acoes', selAmb, selCh, statusItem),
        );
      });

      const btImportar = botao(`Importar selecionados (${entradas.length})`, { classe: 'primario' }, async () => {
        const selecionados = linhasUi.filter((l) => l.chk.checked);
        if (!selecionados.length) return;
        btImportar.disabled = true;
        let okCount = 0;
        for (const item of selecionados) {
          // O desafio é por host (alvo do servidor), então cada item crítico confirma o seu.
          const corpoItem = {
            nome: txt(item.ent.apelido || item.ent.nome || item.ent.host),
            ambiente: item.selAmb.value,
            transporte: item.ent.transporte || 'direto',
            host: item.ent.host,
            porta: Number(item.ent.porta) || 22,
            usuario_remoto: item.ent.usuario_remoto || 'operador',
            origem_chave: item.selCh.value,
          };
          item.chave = item.chave || chaveDaIntencao();
          try {
            await apiSrv.criar(corpoItem, { nivel3: exigeNivel3Cadastro(corpoItem), chave: await item.chave(corpoItem) });
            item.statusItem.textContent = 'Criado (aguardando host key)';
            okCount++;
          } catch (e) {
            item.statusItem.textContent = `Erro: ${mensagemAmigavel(e)}`;
          }
        }
        await store.carregarPainel();
        avisar(`${okCount} de ${selecionados.length} servidor(es) importado(s) em aguardando_host_key.`);
        btImportar.disabled = false;
      });

      limpar(boxRes, bannerDesc, ...linhas, btImportar);
    } catch (e) {
      msg.hidden = false;
      msg.textContent = mensagemAmigavel(e);
    } finally {
      btInspec.disabled = false;
    }
  });

  const dlg = abrirDialogo({
    titulo: 'Importar do SSH local (rascunho saneado)',
    corpo: [
      h('p.apoio', 'Lê somente ~/.ssh/config ou ~/.ssh/config.d/*.conf (nunca lê chaves privadas) após confirmação Nível 3.'),
      campo('Arquivo relativo em ~/.ssh/ (opcional)', inCam),
      btInspec, msg, boxRes,
    ],
    rodape: [botao('Fechar', {}, () => dlg.close())],
  });
  return dlg;
}

function modalPermissoes(srv, apiSrv, deps) {
  if (!srv) return null;
  if (!podeGerirServidores()) {
    const dlgRo = abrirDialogo({
      titulo: `Permissões · ${revelarTexto(srv.nome, srv.id)}`,
      corpo: [
        h('p', `Seu nível efetivo neste servidor: ${ROTULO_PERMISSAO[srv.permissao_efetiva] || txt(srv.permissao_efetiva, 'Sem acesso')}.`),
        h('p.apoio', 'A edição completa de permissões é restrita a administradores.'),
      ],
      rodape: [botao('Fechar', {}, () => dlgRo.close())],
    });
    return dlgRo;
  }

  const box = h('div.srv-wrap', h('progress.srv-prog', { 'aria-label': 'Carregando permissões' }));
  const msg = h('p.erro-msg', { hidden: true, role: 'alert' });
  let etagAtual = '';
  let dirty = false;
  let ampliouPastas = false;
  let controlesFunc = [];
  let controlesPessoas = [];
  const chavePerm = chaveDaIntencao();
  const btSalvar = botao('Salvar permissões', { classe: 'primario', disabled: true });

  const marcarDirty = () => {
    dirty = true;
    btSalvar.disabled = false;
  };

  async function carregar() {
    try {
      const { dados } = await apiSrv.obterPermissoes(srv.id);
      etagAtual = txt(dados.etag);
      const perms = Array.isArray(dados.permissoes) ? dados.permissoes : [];
      const pessoas = (Array.isArray(dados.pessoas) ? dados.pessoas : [])
        .filter((p) => p && p.escopo_acesso !== 'so_apps');
      controlesFunc = [];
      controlesPessoas = [];

      const faixaRegra = h('div.faixa.vez',
        'Interseção mínima: nivel_efetivo = min(nivel_pessoa, nivel_funcionario). Elevar para "operar" ou liberar escrita em produção/banco exige Nível 3.');
      const faixaProd = ambienteCritico(srv.ambiente)
        ? h('div.srv-alerta-critico', { role: 'status' }, 'Servidor de PRODUÇÃO / BANCO — qualquer escrita exige confirmação Nível 3.')
        : null;

      const secFunc = h('div.srv-wrap',
        h('strong', 'Funcionários (Agentes)'),
        ...perms.map((p) => {
          const sel = h('select', { 'aria-label': `Permissão ${txt(p.funcionario_id)}` },
            ...NIVEIS_PERMISSAO.map((n) => h('option', { value: n, selected: n === p.nivel_permissao }, ROTULO_PERMISSAO[n])),
          );
          const inPastas = h('input', {
            type: 'text',
            value: Array.isArray(p.pastas_permitidas) ? p.pastas_permitidas.join(', ') : '',
            placeholder: '/srv/app (opcional)',
          });
          const pastasOrig = inPastas.value;
          sel.addEventListener('change', marcarDirty);
          inPastas.addEventListener('input', () => {
            if (inPastas.value !== pastasOrig) ampliouPastas = true;
            marcarDirty();
          });
          controlesFunc.push({ item: p, sel, inPastas });
          return h('div.srv-linha-item',
            h('div.srv-card-meta',
              criarAvatar(txt(p.funcionario_id), 'ocioso', 'p'),
              revelarSpan('mono', p.slug ? `@${p.slug}` : p.funcionario_id),
              p.cargo ? revelarSpan('apoio', p.cargo) : null,
            ),
            h('div.srv-card-acoes', sel, inPastas),
          );
        }),
      );

      const secPessoas = h('div.srv-wrap',
        h('strong', 'Pessoas (Membros humanos — escopo completo)'),
        ...(pessoas.length
          ? pessoas.map((pe) => {
            const sel = h('select', { 'aria-label': `Permissão pessoa ${txt(pe.pessoa)}` },
              ...NIVEIS_PERMISSAO.map((n) => h('option', { value: n, selected: n === pe.nivel_permissao }, ROTULO_PERMISSAO[n])),
            );
            sel.addEventListener('change', marcarDirty);
            controlesPessoas.push({ item: pe, sel });
            return h('div.srv-linha-item',
              h('div.srv-card-meta', revelarSpan('', pe.nome || pe.pessoa), h('span.mono', txt(pe.pessoa))),
              sel,
            );
          })
          : [h('p.apoio', 'Nenhum membro humano elegível retornado.')]),
      );

      limpar(box, faixaProd, faixaRegra, secFunc, secPessoas);
    } catch (e) {
      limpar(box, h('div.faixa.erro', mensagemAmigavel(e)));
    }
  }

  let dlg;
  btSalvar.addEventListener('click', async () => {
    if (!dirty) return;
    msg.hidden = true;
    btSalvar.disabled = true;
    const permissoes = controlesFunc.map(({ item, sel, inPastas }) => {
      const pastas = txt(inPastas.value).split(',').map((s) => s.trim()).filter(Boolean);
      return {
        funcionario_id: item.funcionario_id,
        nivel_permissao: sel.value,
        ...(pastas.length ? { pastas_permitidas: pastas } : {}),
      };
    });
    const pessoas = controlesPessoas.map(({ item, sel }) => ({
      pessoa: item.pessoa,
      nivel_permissao: sel.value,
    }));
    try {
      const corpoPerm = { permissoes, pessoas, etag: etagAtual || undefined };
      await apiSrv.salvarPermissoes(srv.id, corpoPerm, {
        nivel3: exigeNivel3Permissoes(srv.ambiente, { permissoes, pessoas, ampliouPastas }),
        chave: await chavePerm(corpoPerm),
      });
      avisar('Permissões atualizadas.');
      if (deps.aoConcluir) deps.aoConcluir();
      dlg.close();
    } catch (e) {
      msg.hidden = false;
      msg.textContent = e instanceof ErroApi && e.status === 409
        ? 'Conflito de versão (409). Outro administrador alterou as permissões — revise antes de salvar novamente.'
        : mensagemAmigavel(e);
      btSalvar.disabled = false;
    }
  });

  dlg = abrirDialogo({
    titulo: `Permissões · ${revelarTexto(srv.nome, srv.id)}`,
    corpo: [box, msg],
    rodape: [botao('Fechar', {}, () => dlg.close()), btSalvar],
  });
  carregar();
  return dlg;
}

function modalChave(srv, alterada, apiSrv, store, deps = {}) {
  if (!srv) return null;
  const modoAlterada = alterada || srv.estado_conexao === 'chave_alterada';
  if (modoAlterada) definirTelaSegura(true);

  const msg = h('p.erro-msg', { hidden: true, role: 'alert' });
  const corpo = [];

  if (deps.ehNo) {
    corpo.push(
      h('p', 'Impressão digital TLS do pareamento do Nó do Núcleo:'),
      h('div.srv-fp-box', revelarSpan('mono', srv.impressao_digital || srv.impressao_digital_sha256, '(não disponível)')),
    );
  } else {
    corpo.push(
      h('div.srv-card-meta',
        h('span.selo', ROTULO_ORIGEM_CHAVE[srv.origem_chave] || txt(srv.origem_chave, 'cofre')),
        srv.host_key_algoritmo ? h('span.mono', txt(srv.host_key_algoritmo)) : null,
      ),
    );
    if (srv.chave_publica_openssh) {
      corpo.push(h('div.srv-fp-box',
        h('strong', 'Chave pública OpenSSH (a chave privada permanece no cofre):'),
        h('pre.mono', txt(srv.chave_publica_openssh)),
        botao('Copiar chave pública', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
          const ok = await copiarTextoSeguro(srv.chave_publica_openssh);
          avisar(ok ? 'Chave pública copiada.' : 'Não foi possível copiar.', !ok);
        }),
      ));
    }
  }

  let dlg;
  const rodape = [];

  if (!deps.ehNo && modoAlterada) {
    const novaFp = txt(srv.impressao_digital_divergente_sha256 || srv.impressao_digital_nova_sha256);
    const chkForaBanda = h('input', { type: 'checkbox' });
    const inMotivo = h('input', { type: 'text', placeholder: 'Motivo (ex.: reinstalação do sistema)' });

    corpo.push(
      h('div.srv-alerta-critico', { role: 'alert' },
        'A chave criptográfica deste servidor mudou. Isso acontece após reinstalação do sistema ou pode indicar interceptação de rede (MITM). Só reconfirme após validar a nova impressão digital por outro canal.'),
      h('div.srv-fp-comp',
        h('div.srv-fp-box',
          h('strong', 'Chave anterior (pinada)'),
          h('div.mono', txt(srv.host_key_algoritmo, 'ssh-ed25519')),
          revelarSpan('mono', srv.impressao_digital_sha256, '(sem pin anterior)'),
          srv.host_key_confirmada_em ? h('small.apoio', dataHora(srv.host_key_confirmada_em)) : null,
        ),
        h('div.srv-fp-box',
          h('strong', 'Nova chave recebida'),
          h('div.mono', txt(srv.host_key_divergente_algoritmo || srv.host_key_algoritmo, 'ssh-ed25519')),
          revelarSpan('mono', novaFp, '(pendente de leitura)'),
          revelarSpan('mono', `${txt(srv.host)}:${txt(srv.porta, '22')}`),
        ),
      ),
      h('label.srv-cab', chkForaBanda, h('span', 'Validei a nova impressão digital SHA-256 fora de banda')),
      campo('Motivo da reconfirmação (opcional)', inMotivo),
    );

    if (podeGerirServidores()) {
      const chaveReconf = chaveDaIntencao();
      const btReconf = botao('Reconfirmar nova chave (Nível 3)', { classe: 'perigo' }, async () => {
        msg.hidden = true;
        if (!chkForaBanda.checked || !novaFp) {
          msg.hidden = false;
          msg.textContent = 'Marque a validação fora de banda para reconfirmar a nova impressão digital.';
          return;
        }
        btReconf.disabled = true;
        try {
          const corpoReconf = {
            impressao_digital_sha256: novaFp,
            algoritmo: srv.host_key_divergente_algoritmo || srv.host_key_algoritmo,
            motivo_reconfirmacao: txt(inMotivo.value).trim() || undefined,
          };
          await apiSrv.confirmarChave(srv.id, corpoReconf, { nivel3: true, chave: await chaveReconf(corpoReconf) });
          avisar('Nova chave reconfirmada com sucesso.');
          await store.carregarPainel();
          dlg.close();
        } catch (e) {
          msg.hidden = false;
          msg.textContent = e instanceof ErroApi && e.status === 409 && e.codigo === 'servidor.chave_divergente'
            ? 'Impressão digital divergente no servidor (409). Servidor mantido bloqueado.'
            : mensagemAmigavel(e);
          btReconf.disabled = false;
        }
      });
      const btPausar = botao('Pausar servidor', { classe: 'fantasma' }, async () => {
        try {
          await apiSrv.atualizar(srv.id, { pausado: true, etag: srv.etag });
          await store.carregarPainel();
          dlg.close();
        } catch (e) { msg.hidden = false; msg.textContent = mensagemAmigavel(e); }
      });
      rodape.push(btPausar, btReconf);
    }
    rodape.unshift(botao('Fechar e manter bloqueado', {}, () => dlg.close()));
  } else if (!deps.ehNo && srv.estado_conexao === 'aguardando_host_key' && podeGerirServidores()) {
    const inFp = h('input', { type: 'text', placeholder: 'SHA256:...', value: txt(srv.impressao_digital_sha256) });
    const btSondar = botao('Obter impressão digital', { classe: 'pequeno', 'data-acao': 'sondar-fp-tofu' }, async () => {
      msg.hidden = true;
      btSondar.disabled = true;
      try {
        const res = await apiSrv.testarChave({ servidor_id: srv.id });
        const fp = txt(res && res.impressao_digital_sha256).trim();
        if (fp) {
          inFp.value = fp;
          avisar(`Impressão digital obtida (${txt(res.algoritmo, 'SSH')}). Confira e clique em Confirmar pin TOFU.`);
        } else {
          msg.hidden = false;
          msg.textContent = 'O servidor respondeu sem impressão digital SHA-256.';
        }
      } catch (e) {
        msg.hidden = false;
        msg.textContent = mensagemAmigavel(e);
      } finally {
        btSondar.disabled = false;
      }
    });
    const btConfirmar = botao('Confirmar pin TOFU', { classe: 'primario', 'data-acao': 'confirmar-pin-tofu' }, async () => {
      msg.hidden = true;
      const fp = txt(inFp.value).trim();
      if (!/^SHA256:[A-Za-z0-9+/=_-]{32,64}$/.test(fp)) {
        msg.hidden = false;
        msg.textContent = 'Informe uma impressão digital válida (SHA256:...) ou clique em "Obter impressão digital".';
        return;
      }
      btConfirmar.disabled = true;
      try {
        await apiSrv.confirmarChave(srv.id, { impressao_digital_sha256: fp });
        avisar('Impressão digital confirmada.');
        await store.carregarPainel();
        dlg.close();
      } catch (e) {
        msg.hidden = false;
        const obs = txt(e && e.detalhes && e.detalhes.impressao_digital_observada_sha256);
        msg.textContent = obs
          ? `${mensagemAmigavel(e)} Observada no servidor: ${obs}`
          : mensagemAmigavel(e);
      } finally {
        btConfirmar.disabled = false;
      }
    });
    corpo.push(
      h('p.apoio', 'Servidor aguardando pin TOFU. Obtenha a impressão digital e confirme para liberar operações.'),
      h('div.acoes', btSondar),
      campo('Impressão digital SHA-256', inFp),
    );
    rodape.push(
      botao('Fechar', {}, () => dlg.close()),
      btConfirmar,
    );
  } else {
    if (!deps.ehNo) {
      corpo.push(h('div.srv-fp-box',
        h('strong', 'Impressão digital pinada (SHA-256)'),
        revelarSpan('mono', srv.impressao_digital_sha256, '(não pinada)'),
      ));
    }
    rodape.push(botao('Fechar', {}, () => dlg.close()));
  }

  corpo.push(msg);
  dlg = abrirDialogo({
    titulo: modoAlterada ? `Chave alterada · ${revelarTexto(srv.nome, srv.id)}` : `Chave & Host Key · ${revelarTexto(srv.nome, srv.id || srv.no)}`,
    corpo,
    rodape,
    aoFechar: () => { if (modoAlterada) definirTelaSegura(false); },
  });
  return dlg;
}

function modalEditar(srv, apiSrv, store) {
  if (!srv || !podeGerirServidores()) return null;
  const inNome = h('input', { type: 'text', value: txt(srv.nome) });
  const selAmb = h('select', {}, ...AMBIENTES.map((a) => h('option', { value: a, selected: a === srv.ambiente }, ROTULO_AMBIENTE[a])));
  const inHost = h('input', { type: 'text', value: txt(srv.host) });
  const inPorta = h('input', { type: 'number', value: String(srv.porta || 22), min: '1', max: '65535' });
  const inUser = h('input', { type: 'text', value: txt(srv.usuario_remoto) });
  const inPasta = h('input', { type: 'text', value: txt(srv.pasta_padrao) });
  const ehCfAccess = srv.transporte === 'cloudflared_access';
  const inHostAccess = ehCfAccess ? h('input', { type: 'text', value: txt(srv.hostname_access), placeholder: 'ssh.exemplo.com' }) : null;
  const cfAtual = txt(srv.cf_access_token_cofre_id);
  const selCfAccess = ehCfAccess ? h('select', {},
    h('option', { value: '' }, 'Nenhum (túnel sem Service Token)'),
    cfAtual ? h('option', { value: cfAtual, selected: true }, cfAtual) : null,
  ) : null;
  if (ehCfAccess) {
    apiSrv.listarChavesCofre().then(({ dados }) => {
      const elegiveis = (dados.chaves || []).filter((c) => c && c.tipo_valor === 'secreto_local');
      const achouAtual = !cfAtual || elegiveis.some((c) => c.id === cfAtual);
      limpar(selCfAccess,
        h('option', { value: '', selected: !cfAtual }, 'Nenhum (túnel sem Service Token)'),
        !achouAtual ? h('option', { value: cfAtual, selected: true }, `${cfAtual} (atual)`) : null,
        ...elegiveis.map((c) => h('option', { value: c.id, selected: c.id === cfAtual }, `${revelarTexto(c.nome, c.id)} ${c.sufixo ? `(${revelarTexto(c.sufixo)})` : ''}`)),
      );
    }).catch(() => {});
  }
  const chkRo = h('input', { type: 'checkbox', checked: !!srv.usuario_restrito_ro });
  const chkPriv = h('input', { type: 'checkbox', checked: !!srv.permitir_destino_privado });
  const chkLoop = h('input', { type: 'checkbox', checked: !!srv.permitir_loopback });
  const chkAcessoLivre = h('input', { type: 'checkbox', checked: !!srv.acesso_livre_agentes });
  const avisoReset = h('div.faixa.vez', { hidden: true },
    'Alterar host, porta ou hostname Access exige Nível 3, limpa o pin atual e retorna o servidor para aguardando_host_key.');
  const msg = h('p.erro-msg', { hidden: true, role: 'alert' });

  function montarPatch() {
    const p = { etag: srv.etag };
    if (txt(inNome.value).trim() !== txt(srv.nome)) p.nome = txt(inNome.value).trim();
    if (selAmb.value !== srv.ambiente) p.ambiente = selAmb.value;
    if (txt(inHost.value).trim() !== txt(srv.host)) p.host = txt(inHost.value).trim();
    if (Number(inPorta.value) !== Number(srv.porta || 22)) p.porta = Number(inPorta.value);
    if (txt(inUser.value).trim() !== txt(srv.usuario_remoto)) p.usuario_remoto = txt(inUser.value).trim();
    if (txt(inPasta.value).trim() !== txt(srv.pasta_padrao)) p.pasta_padrao = txt(inPasta.value).trim();
    if (ehCfAccess) {
      if (txt(inHostAccess.value).trim() !== txt(srv.hostname_access)) p.hostname_access = txt(inHostAccess.value).trim();
      const novoCf = txt(selCfAccess.value).trim();
      if (novoCf !== cfAtual) p.cf_access_token_cofre_id = novoCf || null;
    }
    if (!!chkRo.checked !== !!srv.usuario_restrito_ro) p.usuario_restrito_ro = !!chkRo.checked;
    if (!!chkPriv.checked !== !!srv.permitir_destino_privado) p.permitir_destino_privado = !!chkPriv.checked;
    if (!!chkLoop.checked !== !!srv.permitir_loopback) p.permitir_loopback = !!chkLoop.checked;
    if (!!chkAcessoLivre.checked !== !!srv.acesso_livre_agentes) p.acesso_livre_agentes = !!chkAcessoLivre.checked;
    return p;
  }

  const checarAviso = () => { avisoReset.hidden = !alteraDestinoHostKey(montarPatch(), srv); };
  inHost.addEventListener('input', checarAviso);
  inPorta.addEventListener('input', checarAviso);
  if (inHostAccess) inHostAccess.addEventListener('input', checarAviso);

  let dlg;
  const chaveEdicao = chaveDaIntencao();
  const btSalvar = botao('Salvar alterações', { classe: 'primario' }, async () => {
    msg.hidden = true;
    btSalvar.disabled = true;
    const patch = montarPatch();
    try {
      await apiSrv.atualizar(srv.id, patch, { nivel3: exigeNivel3Edicao(patch), chave: await chaveEdicao(patch) });
      avisar('Servidor atualizado.');
      await store.carregarPainel();
      dlg.close();
    } catch (e) {
      msg.hidden = false;
      msg.textContent = mensagemAmigavel(e);
      btSalvar.disabled = false;
    }
  });

  dlg = abrirDialogo({
    titulo: `Editar · ${revelarTexto(srv.nome, srv.id)}`,
    corpo: [
      h('div.srv-modal-grade',
        campo('Nome', inNome), campo('Ambiente', selAmb),
        campo('Host', inHost), campo('Porta', inPorta),
        campo('Usuário remoto', inUser), campo('Pasta padrão', inPasta),
        inHostAccess ? campo('Hostname Access (FQDN)', inHostAccess) : null,
        selCfAccess ? campo('Service Token Cloudflare Access (cofre)', selCfAccess) : null,
      ),
      h('label.srv-cab', chkRo, h('span', 'Usuário remoto dedicado somente leitura sem privilégios')),
      h('label.srv-cab', chkPriv, h('span', 'Permitir destino privado RFC 1918/ULA/CGNAT (Nível 3)')),
      h('label.srv-cab', chkLoop, h('span', 'Permitir loopback (Nível 3)')),
      h('label.srv-cab', chkAcessoLivre, h('span', 'Acesso livre para agentes (VPS gerida pelos agentes, sem aprovação por comando; Nível 3)')),
      avisoReset, msg,
    ],
    rodape: [botao('Cancelar', {}, () => dlg.close()), btSalvar],
  });
  return dlg;
}

function modalTunel(srv, apiSrv, store, deps = {}) {
  if (!srv) return null;
  const permiteTcp = deps.permiteTcp !== undefined
    ? !!deps.permiteTcp
    : !!(store.estado.capacidades && store.estado.capacidades.tunel_tcp_loopback);

  const selBind = h('select', { disabled: !permiteTcp, 'aria-label': 'Tipo de vínculo local' },
    h('option', { value: 'uds', selected: true }, ROTULO_TIPO_BIND.uds),
    permiteTcp ? h('option', { value: 'tcp_loopback' }, ROTULO_TIPO_BIND.tcp_loopback) : null,
  );
  const inPortaLocal = h('input', { type: 'number', value: '0', min: '0', max: '65535' });
  const wrapPortaLocal = campo('Porta local em 127.0.0.1 (0 = automática ou 1024..65535)', inPortaLocal);
  wrapPortaLocal.hidden = true;

  const inHostRem = h('input', { type: 'text', value: '127.0.0.1', required: true });
  const inPortaRem = h('input', { type: 'number', value: '5432', min: '1', max: '65535', required: true });
  const inTtl = h('input', { type: 'number', value: '900', min: '60', max: '3600' });
  const inDesc = h('input', { type: 'text', placeholder: 'Descrição curta (opcional)' });
  const msg = h('p.erro-msg', { hidden: true, role: 'alert' });

  selBind.addEventListener('change', () => {
    wrapPortaLocal.hidden = selBind.value !== 'tcp_loopback';
  });

  let dlg;
  const chaveTunel = chaveDaIntencao();
  const btAbrir = botao(ambienteCritico(srv.ambiente) ? 'Abrir túnel (Nível 3)' : 'Abrir túnel', { classe: 'primario' }, async () => {
    msg.hidden = true;
    btAbrir.disabled = true;
    try {
      const corpoTunel = {
        tipo_bind: selBind.value,
        porta_local: selBind.value === 'tcp_loopback' ? Number(inPortaLocal.value || 0) : undefined,
        host_remoto: txt(inHostRem.value).trim(),
        porta_remota: Number(inPortaRem.value),
        ttl_s: clampTtlTunel(inTtl.value),
        descricao: txt(inDesc.value).trim() || undefined,
      };
      await apiSrv.abrirTunel(srv.id, corpoTunel, { nivel3: ambienteCritico(srv.ambiente), chave: await chaveTunel(corpoTunel), permiteTcp });
      avisar('Túnel SSH aberto.');
      if (deps.aoConcluir) deps.aoConcluir();
      dlg.close();
    } catch (e) {
      msg.hidden = false;
      msg.textContent = mensagemAmigavel(e);
      btAbrir.disabled = false;
    }
  });

  dlg = abrirDialogo({
    titulo: `Novo túnel · ${revelarTexto(srv.nome, srv.id)}`,
    corpo: [
      !permiteTcp
        ? h('div.faixa.vez', 'Isolamento multi-usuário ativo: túneis vinculados exclusivamente a Soquete Unix local (0600).')
        : h('p.apoio', 'O vínculo TCP restringe-se exclusivamente a 127.0.0.1 (nunca 0.0.0.0).'),
      campo('Tipo de vínculo local', selBind),
      wrapPortaLocal,
      h('div.srv-modal-grade',
        campo('Host remoto (allowlist)', inHostRem),
        campo('Porta remota', inPortaRem),
        campo('TTL (60..3600 s)', inTtl),
        campo('Descrição', inDesc),
      ),
      msg,
    ],
    rodape: [botao('Cancelar', {}, () => dlg.close()), btAbrir],
  });
  return dlg;
}
