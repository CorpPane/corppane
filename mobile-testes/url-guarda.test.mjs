import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  PARAMETROS_PROIBIDOS_URL,
  contemParametroProibido,
  normalizarHostPermitido,
  validarCaminhoDeepLink,
  validarRotaMidiaLocal,
  validarRotaNativa,
  validarUrlExterna,
  validarUrlPermitida,
} from '../mobile/ponte/url-guarda.mjs';

const RAIZ = resolve(fileURLToPath(new URL('..', import.meta.url)));

const HOSTS_EXEMPLO = ['nucleo.exemplo'];

// Os 13 vetores maliciosos normativos de Sec-W2 / CM-41.2 / W-121 / M-13
const TREZE_VETORES_MALICIOSOS_SEC_W2 = [
  { nome: '1. sufixo enganoso (<host>.evil.exemplo)', url: 'https://nucleo.exemplo.evil.exemplo/orq/caixa' },
  { nome: '2. userinfo (@)', url: 'https://nucleo.exemplo@evil.exemplo/orq/caixa' },
  { nome: '3. percent-encoding na autoridade (%2e)', url: 'https://nucleo%2eexemplo/orq/caixa' },
  { nome: '4. letras maiúsculas mistas', url: 'https://Nucleo.Exemplo/orq/caixa' },
  { nome: '5. porta fora do padrão (:444)', url: 'https://nucleo.exemplo:444/orq/caixa' },
  { nome: '6. esquema http://', url: 'http://nucleo.exemplo/orq/caixa' },
  { nome: '7. esquema javascript:', url: 'javascript:alert(1)' },
  { nome: '8. esquema data:', url: 'data:text/html,<script>alert(1)</script>' },
  { nome: '9. esquema blob:', url: 'blob:https://nucleo.exemplo/550e8400-e29b-41d4-a716-446655440000' },
  { nome: '10. esquema file:', url: 'file:///etc/passwd' },
  { nome: '11. esquema intent://', url: 'intent://nucleo.exemplo/#Intent;scheme=https;end' },
  { nome: '12. esquema customizado', url: 'orquestrador://parear?codigo=abc' },
  { nome: '13. homógrafo Unicode IDN (ômicron grego U+03BF)', url: 'https://nucleo.c\u03bfm/orq/caixa' },
];

test('Sec-W2 / CM-41.2: bloqueia todos os 13 vetores maliciosos em validarUrlPermitida', () => {
  for (const caso of TREZE_VETORES_MALICIOSOS_SEC_W2) {
    const res = validarUrlPermitida(caso.url, HOSTS_EXEMPLO);
    assert.equal(res.permitida, false, `deveria bloquear ${caso.nome}`);
    assert.equal(res.acao, 'bloquear', `acao deveria ser bloquear para ${caso.nome}`);
  }
});

test('Sec-W2: bloqueia variações extras (esquema maiúsculo, barra invertida, controle, Punycode xn--, porta vazia :)', () => {
  const extras = [
    'HTTPS://nucleo.exemplo/orq/caixa',
    'https://nucleo.exemplo\\evil.exemplo/orq/caixa',
    'https://nucleo.exemplo/\u0000',
    'https://xn--nucleo-abc.exemplo/orq/caixa',
    'https://user:pass@nucleo.exemplo/',
    'https://nucleo.exemplo:/orq/caixa',
    'https:///sem-host',
    '',
  ];
  for (const url of extras) {
    const res = validarUrlPermitida(url, HOSTS_EXEMPLO);
    assert.equal(res.permitida, false, `deveria bloquear extra: ${JSON.stringify(url)}`);
  }
  assert.equal(validarUrlPermitida('https://nucleo.exemplo:/', HOSTS_EXEMPLO, { portaEsperada: '443' }).permitida, false);
  assert.equal(validarUrlPermitida('https://nucleo.exemplo/', []).permitida, false);
});

test('Sec-W2: aceita URL HTTPS estruturalmente limpa no host exato da allowlist', () => {
  const ok = validarUrlPermitida('https://nucleo.exemplo/orq/por-ti?tipo=duvida', HOSTS_EXEMPLO);
  assert.equal(ok.permitida, true);
  assert.equal(ok.acao, 'permitir');
  assert.equal(ok.host, 'nucleo.exemplo');
  assert.equal(ok.caminho, '/orq/por-ti');

  const comPorta = validarUrlPermitida('https://nucleo.exemplo:8443/mesa', HOSTS_EXEMPLO, { portaEsperada: '8443' });
  assert.equal(comPorta.permitida, true);
  assert.equal(normalizarHostPermitido('nucleo.exemplo'), 'nucleo.exemplo');
  assert.equal(normalizarHostPermitido('Nucleo.Exemplo'), null);
  assert.equal(normalizarHostPermitido('*.nucleo.exemplo'), null);
});

test('Sec-W1 / Sec-W2: validarUrlExterna aceita HTTPS público limpo e rejeita vetores perigosos/locais/IPv4/porta vazia', () => {
  const ok = validarUrlExterna('https://apps-isolados.exemplo/abrir?aba=1');
  assert.equal(ok.permitida, true);
  assert.equal(ok.acao, 'abrir_externo');

  for (const ruim of [
    'http://apps-isolados.exemplo/',
    'javascript:void(0)',
    'data:text/plain,oi',
    'file:///tmp/x',
    'intent://scan/#Intent;end',
    'https://localhost/x',
    'https://sub.localhost/x',
    'https://127.0.0.1/x',
    'https://10.0.0.1/x',
    'https://-bad.exemplo/',
    'https://bad-.exemplo/',
    'https://apps-isolados.exemplo:/',
    'https://apps-isolados.exemplo:8443/',
    'https://a@apps-isolados.exemplo/',
    'https://apps%2eisolados.exemplo/',
    'https://Apps-Isolados.Exemplo/',
    'https://xn--apps-abc.exemplo/',
    'https://apps.c\u03bfm/',
  ]) {
    assert.equal(validarUrlExterna(ruim).permitida, false, `externa deveria bloquear: ${ruim}`);
  }
});

test('CM-42.2 / CM-18: validarRotaNativa aceita apenas /api/v1/* e /api/orq/* e bloqueia 24 parâmetros proibidos', () => {
  assert.equal(validarRotaNativa('/api/v1/sincronizar/delta?desde_seq=g1:10&sessao=s1').valida, true);
  assert.equal(validarRotaNativa('/api/orq/ditado/transcrever').valida, true);

  for (const ruim of [
    'https://nucleo.exemplo/api/v1/caixa',
    '/api/v2/caixa',
    '/outro/recurso',
    '/api/v1/../segredo',
    '/api/v1/%2e%2e/segredo',
    '/api/v1/a/.%2e/b',
    '/api/v1/a//b',
    '/api/v1/a\\b',
    '/api/v1/a%5cb',
    '/api/v1/a%2fb',
    '/api/v1/a@evil',
    '/api/v1/a#frag',
  ]) {
    assert.equal(validarRotaNativa(ruim).valida, false, `rota deveria falhar: ${ruim}`);
  }

  assert.equal(PARAMETROS_PROIBIDOS_URL.size, 24);
  for (const param of PARAMETROS_PROIBIDOS_URL) {
    assert.equal(contemParametroProibido(`${param}=valor`), true, `deveria bloquear param ${param}`);
    assert.equal(validarRotaNativa(`/api/v1/caixa?${param}=abc`).valida, false);
    assert.equal(validarRotaNativa(`/api/v1/caixa?${param.toUpperCase()}=abc`).valida, false);
  }
  // Decodificação percent-encoding em chave de query (ex.: access%5ftoken)
  assert.equal(validarRotaNativa('/api/v1/caixa?access%5ftoken=abc').valida, false);
  // Parâmetro `sessao` continua permitido
  assert.equal(validarRotaNativa('/api/v1/conversas?sessao=conv_1').valida, true);
});

test('W-130.1 / CM-36.2 / CM-34.5: validarRotaMidiaLocal exige id opaco >= 22 chars (>= 128 bits)', () => {
  for (const boa of [
    '/api/v1/areas/trabalho/arquivos/conteudo?caminho=docs/a.png',
    '/api/v1/areas/trabalho/arquivos/previa?caminho=docs/a.html',
    '/api/v1/areas/trabalho/arquivos/pdf/pagina/1',
    '/api/v1/midias/0123456789abcdefABCDEF',
  ]) {
    assert.equal(validarRotaMidiaLocal(boa).valida, true, `midia deveria passar: ${boa}`);
  }
  for (const ruim of [
    '/api/v1/aparelhos',
    '/api/v1/areas/trabalho/arquivos/pdf/pagina/0',
    '/api/v1/areas/trabalho/arquivos/excluir',
    '/api/v1/midias/curto',
    '/api/v1/midias/0123456789abcdef', // 16 chars (< 22 / < 128 bits) — deve falhar
    '/api/v1/midias/0123456789abcdefABCDEF?token=123',
  ]) {
    assert.equal(validarRotaMidiaLocal(ruim).valida, false, `midia deveria falhar: ${ruim}`);
  }
});

test('Sec-W6 / R1-MOB-15: validarCaminhoDeepLink preserva #rascunho e query legítima e bloqueia CM-18 em query/fragmento', () => {
  const r1 = validarCaminhoDeepLink('/conversas/nova#rascunho=r1');
  assert.equal(r1.valido, true);
  assert.equal(r1.caminho, '/conversas/nova');
  assert.equal(r1.destino, '/conversas/nova#rascunho=r1');
  assert.equal(r1.fragmento, 'rascunho=r1');

  const r2 = validarCaminhoDeepLink('/orq/por-ti?tipo=duvida&id=42');
  assert.equal(r2.valido, true);
  assert.equal(r2.caminho, '/orq/por-ti');
  assert.equal(r2.destino, '/orq/por-ti?tipo=duvida&id=42');
  assert.equal(r2.query, 'tipo=duvida&id=42');

  assert.equal(validarCaminhoDeepLink('/orq/por-ti?token=segredo').valido, false);
  assert.equal(validarCaminhoDeepLink('/conversas/nova#token=segredo').valido, false);
  assert.equal(validarCaminhoDeepLink('/conversas/nova#access_token=vazado').valido, false);
  assert.equal(validarCaminhoDeepLink('/orq/../admin').valido, false);
  assert.equal(validarCaminhoDeepLink('https://evil.exemplo/orq/caixa').valido, false);
});

test('Sec-W2 (estático): zero uso de startsWith/hasPrefix nos validadores JS, Kotlin e Swift', () => {
  const arquivos = [
    'mobile/ponte/url-guarda.mjs',
    'mobile/ponte/nativo-contrato.mjs',
    'mobile/ponte/fila-offline.mjs',
    'mobile/android/app/src/main/java/com/orquestrador/mobile/MainActivity.kt',
    'mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt',
    'mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorFirebaseMessagingService.kt',
    'mobile/ios/App/App/AppDelegate.swift',
    'mobile/ios/App/App/OrquestradorBridgePlugin.swift',
    'mobile/ios/App/NotificationServiceExtension/NotificationServiceExtension.swift',
  ];
  for (const rel of arquivos) {
    const src = readFileSync(resolve(RAIZ, rel), 'utf8');
    const limpo = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.equal(/\.\s*(?:startsWith|hasPrefix)\s*\(/.test(limpo), false, `${rel} não pode usar startsWith/hasPrefix`);
  }
});

test('visualizador (D8): miniatura entra na lista fechada de mídia sem abrir mais nada', () => {
  for (const boa of [
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg&lado=1024',
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg&lado=256',
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg',
    '/api/v1/midias/0123456789abcdefABCDEF/miniatura?lado=1024',
    '/api/v1/midias/0123456789abcdefABCDEF/miniatura',
  ]) {
    assert.equal(validarRotaMidiaLocal(boa).valida, true, `miniatura deveria passar: ${boa}`);
  }
  for (const ruim of [
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg&lado=4096', // lado fora da lista
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg&lado=', // lado vazio
    '/api/v1/areas/trabalho/arquivos/miniatura?caminho=fotos/a.jpg&formato=svg', // parâmetro novo
    '/api/v1/areas/trabalho/arquivos/miniatura/extra?caminho=a.jpg',
    '/api/v1/areas/trabalho/arquivos/texto?caminho=a.md', // texto vai pela API JSON, não pela mídia
    '/api/v1/midias/0123456789abcdefABCDEF/miniatura?lado=1024&caminho=a.jpg', // mídia não tem caminho
    '/api/v1/midias/0123456789abcdefABCDEF/miniatura?token=1',
    '/api/v1/midias/0123456789abcdefABCDEF/texto',
    '/api/v1/midias/0123456789abcdefABCDEF/miniatura/..',
    '/api/v1/midias/curto/miniatura?lado=256',
    '/api/v1/servidores/srv_1/arquivos/baixar?caminho=/etc/hostname', // remoto fica fora da mídia local
    '/api/orq/drive/arquivo/abc/miniatura?lado=256', // Drive fica fora da mídia local
  ]) {
    assert.equal(validarRotaMidiaLocal(ruim).valida, false, `miniatura deveria falhar: ${ruim}`);
  }
});
