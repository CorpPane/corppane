#![forbid(unsafe_code)]

//! Atalhos globais e de janela do App Desktop com proteção estrita a teclado ABNT2 / `AltGr`
//! (`D-10`, `D-11`, `R1-DSK-05`, `TD-2`).
//!
//! Invariantes bloqueantes:
//! - Defaults globais: `Ctrl+Shift+Space` (Caixa) e `Ctrl+Shift+D` (Por ti).
//! - Proibição absoluta de `Ctrl+Alt+*` (equivale a `AltGr` no layout brasileiro ABNT2),
//!   `Alt+Numpad` e teclas mortas (`´`, `` ` ``, `^`, `~`, `¨`).
//! - Supressão automática de atalhos de janela quando o foco está em `Terminal` ou em aba de
//!   navegador em modo `Assumir`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::desktop_core::ErroDesktop;

/// Atalho global padrão para abrir/restaurar a janela e focar o compositor da Caixa (`D-10`).
pub const ATALHO_GLOBAL_CAIXA: &str = "Ctrl+Shift+Space";
/// Atalho global padrão para abrir/restaurar a janela diretamente em `Por ti` (`D-10`).
pub const ATALHO_GLOBAL_POR_TI: &str = "Ctrl+Shift+D";

/// Teclas mortas do teclado brasileiro ABNT2 que nunca podem ser sequestradas (`D-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeclaMortaAbnt2 {
    Agudo,
    Crase,
    Circunflexo,
    Til,
    Trema,
}

/// Conjunto de modificadores de um atalho de teclado.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Modificadores {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

impl Modificadores {
    pub const fn nenhum() -> Self {
        Self {
            ctrl: false,
            alt: false,
            shift: false,
            meta: false,
        }
    }

    pub const fn ctrl() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: false,
            meta: false,
        }
    }

    pub const fn alt() -> Self {
        Self {
            ctrl: false,
            alt: true,
            shift: false,
            meta: false,
        }
    }

    pub const fn ctrl_shift() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: true,
            meta: false,
        }
    }

    pub const fn algum_ativo(&self) -> bool {
        self.ctrl || self.alt || self.shift || self.meta
    }
}

/// Tecla principal de um atalho.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeclaAtalho {
    Space,
    Caractere(char),
    Funcao(u8),
    Numpad(u8),
    TeclaMorta(TeclaMortaAbnt2),
}

/// Atalho completo normalizado (modificadores + tecla).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AtalhoTeclado {
    pub modificadores: Modificadores,
    pub tecla: TeclaAtalho,
}

impl AtalhoTeclado {
    pub const fn novo(modificadores: Modificadores, tecla: TeclaAtalho) -> Self {
        Self {
            modificadores,
            tecla,
        }
    }
}

/// Superfície atualmente focada dentro da janela Desktop (`D-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocoAtivoJanela {
    Caixa,
    Conversa,
    Editor,
    Terminal,
    NavegadorNormal,
    NavegadorAssumir,
    Outro,
}

/// Ações mapeadas para atalhos globais e de janela (`D-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoAtalho {
    GlobalFocarCaixa,
    GlobalAbrirPorTi,
    PaletaGlobal,
    AlternarRail,
    AlternarPainelLateral,
    AbrirApps,
    NovoPedido,
    NovaAba,
    FecharAba,
    AlternarDestinoExecucao,
    MapaAtalhos,
}

fn eh_caractere_tecla_morta(c: char) -> bool {
    matches!(c, '´' | '`' | '^' | '~' | '¨')
}

/// Valida um atalho contra as regras bloqueantes ABNT2 / `AltGr` (`D-11`, `R1-DSK-05`):
/// - Rejeita qualquer combinação `Ctrl+Alt+*` (equivale a `AltGr` no ABNT2).
/// - Rejeita `Alt+Numpad` (`Alt+0..9` no teclado numérico).
/// - Rejeita qualquer tecla morta (`´`, `` ` ``, `^`, `~`, `¨`).
pub fn validar_atalho(atalho: &AtalhoTeclado) -> Result<(), ErroDesktop> {
    if atalho.modificadores.ctrl && atalho.modificadores.alt {
        return Err(ErroDesktop::entrada_invalida(
            "atalho.conflito_altgr_abnt2",
            "Combinações com Control + Alt são proibidas por conflitarem com AltGr no teclado ABNT2.",
        )
        .com_regra("D-11/R1-DSK-05"));
    }

    match atalho.tecla {
        TeclaAtalho::TeclaMorta(_) => {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.tecla_morta_abnt2",
                "Teclas mortas (´, `, ^, ~, ¨) não podem ser registradas como atalho.",
            )
            .com_regra("D-11/R1-DSK-05"));
        }
        TeclaAtalho::Caractere(c) if eh_caractere_tecla_morta(c) => {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.tecla_morta_abnt2",
                format!("Tecla morta '{c}' não pode ser registrada como atalho."),
            )
            .com_regra("D-11/R1-DSK-05"));
        }
        TeclaAtalho::Caractere(c) if c.is_control() => {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.tecla_invalida",
                "Caractere de controle não pode ser usado como atalho.",
            )
            .com_regra("D-11"));
        }
        TeclaAtalho::Numpad(dig) => {
            if dig > 9 {
                return Err(ErroDesktop::entrada_invalida(
                    "atalho.numpad_invalido",
                    "Dígito Numpad deve estar entre 0 e 9.",
                )
                .com_regra("D-11"));
            }
            if atalho.modificadores.alt {
                return Err(ErroDesktop::entrada_invalida(
                    "atalho.conflito_alt_numpad",
                    "Combinações Alt+Numpad são proibidas para preservar entrada de códigos Alt+Numpad.",
                )
                .com_regra("D-11/R1-DSK-05"));
            }
        }
        TeclaAtalho::Funcao(n) if !(1..=24).contains(&n) => {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.funcao_invalida",
                "Tecla de função deve estar entre F1 e F24.",
            )
            .com_regra("D-10"));
        }
        _ => {}
    }

    Ok(())
}

/// Valida um atalho global de sistema (`RegisterHotKey`), exigindo modificador não ambíguo
/// além de todas as restrições ABNT2 de [`validar_atalho`].
pub fn validar_atalho_global(atalho: &AtalhoTeclado) -> Result<(), ErroDesktop> {
    validar_atalho(atalho)?;
    if !atalho.modificadores.ctrl && !atalho.modificadores.alt && !atalho.modificadores.meta {
        return Err(ErroDesktop::entrada_invalida(
            "atalho.modificador_global_obrigatorio",
            "Atalho global exige ao menos um modificador primário (Ctrl, Alt ou Meta).",
        )
        .com_regra("D-10/D-11"));
    }
    Ok(())
}

/// Analisa uma especificação textual de atalho (ex.: `"Ctrl+Shift+Space"`, `"Alt+Numpad1"`,
/// `"Ctrl+Alt+Q"`) e valida todas as travas ABNT2.
pub fn parsear_e_validar_atalho(espec: &str) -> Result<AtalhoTeclado, ErroDesktop> {
    let limpa = espec.trim();
    if limpa.is_empty() {
        return Err(ErroDesktop::entrada_invalida(
            "atalho.vazio",
            "Especificação de atalho não pode ser vazia.",
        )
        .com_regra("D-10"));
    }

    let mut mods = Modificadores::nenhum();
    let mut tecla: Option<TeclaAtalho> = None;

    for parte_raw in limpa.split('+') {
        let parte = parte_raw.trim();
        if parte.is_empty() {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.sintaxe_invalida",
                "Especificação de atalho contém segmento vazio.",
            )
            .com_regra("D-10"));
        }

        let lower = parte.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => {
                mods.ctrl = true;
                continue;
            }
            "alt" => {
                mods.alt = true;
                continue;
            }
            "altgr" => {
                mods.ctrl = true;
                mods.alt = true;
                continue;
            }
            "shift" => {
                mods.shift = true;
                continue;
            }
            "meta" | "win" | "super" | "cmd" => {
                mods.meta = true;
                continue;
            }
            _ => {}
        }

        if tecla.is_some() {
            return Err(ErroDesktop::entrada_invalida(
                "atalho.multiplas_teclas",
                "Atalho deve conter exatamente uma tecla principal.",
            )
            .com_regra("D-10"));
        }

        let parsed = match lower.as_str() {
            "space" | "espaco" => TeclaAtalho::Space,
            "dead_acute" | "agudo" => TeclaAtalho::TeclaMorta(TeclaMortaAbnt2::Agudo),
            "dead_grave" | "crase" => TeclaAtalho::TeclaMorta(TeclaMortaAbnt2::Crase),
            "dead_circumflex" | "circunflexo" => {
                TeclaAtalho::TeclaMorta(TeclaMortaAbnt2::Circunflexo)
            }
            "dead_tilde" | "til" => TeclaAtalho::TeclaMorta(TeclaMortaAbnt2::Til),
            "dead_diaeresis" | "trema" => TeclaAtalho::TeclaMorta(TeclaMortaAbnt2::Trema),
            _ => {
                if let Some(resto) = lower.strip_prefix("numpad") {
                    let dig = resto.parse::<u8>().map_err(|_| {
                        ErroDesktop::entrada_invalida(
                            "atalho.numpad_invalido",
                            format!("Tecla numpad inválida: {parte}"),
                        )
                    })?;
                    TeclaAtalho::Numpad(dig)
                } else if let Some(resto) = lower.strip_prefix('f')
                    && !resto.is_empty()
                    && resto.bytes().all(|b| b.is_ascii_digit())
                {
                    let num = resto.parse::<u8>().map_err(|_| {
                        ErroDesktop::entrada_invalida(
                            "atalho.funcao_invalida",
                            format!("Tecla de função inválida: {parte}"),
                        )
                    })?;
                    TeclaAtalho::Funcao(num)
                } else {
                    let mut chars = parte.chars();
                    match (chars.next(), chars.next()) {
                        (Some(c), None) => {
                            if eh_caractere_tecla_morta(c) {
                                let morta = match c {
                                    '´' => TeclaMortaAbnt2::Agudo,
                                    '`' => TeclaMortaAbnt2::Crase,
                                    '^' => TeclaMortaAbnt2::Circunflexo,
                                    '~' => TeclaMortaAbnt2::Til,
                                    _ => TeclaMortaAbnt2::Trema,
                                };
                                TeclaAtalho::TeclaMorta(morta)
                            } else {
                                TeclaAtalho::Caractere(c.to_ascii_uppercase())
                            }
                        }
                        _ => {
                            return Err(ErroDesktop::entrada_invalida(
                                "atalho.tecla_desconhecida",
                                format!("Tecla não reconhecida: {parte}"),
                            )
                            .com_regra("D-10"));
                        }
                    }
                }
            }
        };

        tecla = Some(parsed);
    }

    let tecla_final = tecla.ok_or_else(|| {
        ErroDesktop::entrada_invalida(
            "atalho.sem_tecla_principal",
            "Atalho precisa especificar uma tecla principal.",
        )
        .com_regra("D-10")
    })?;

    let atalho = AtalhoTeclado::novo(mods, tecla_final);
    validar_atalho(&atalho)?;
    Ok(atalho)
}

/// Retorna `true` quando os atalhos de janela devem ser suprimidos para não interferir com
/// `Terminal` ou navegador em modo `Assumir` (`D-10`).
pub const fn deve_suprimir_atalhos_janela(foco: FocoAtivoJanela) -> bool {
    matches!(
        foco,
        FocoAtivoJanela::Terminal | FocoAtivoJanela::NavegadorAssumir
    )
}

/// Mapa validado de atalhos globais e de janela do Desktop (`D-10`, `D-11`).
#[derive(Debug, Clone)]
pub struct MapaAtalhosDesktop {
    globais: BTreeMap<AtalhoTeclado, AcaoAtalho>,
    janela: BTreeMap<AtalhoTeclado, AcaoAtalho>,
}

impl MapaAtalhosDesktop {
    /// Constrói o mapa padrão oficial de `D-10` com todas as validações ABNT2 aplicadas.
    pub fn padrao() -> Result<Self, ErroDesktop> {
        let mut mapa = Self {
            globais: BTreeMap::new(),
            janela: BTreeMap::new(),
        };

        mapa.registrar_global(
            parsear_e_validar_atalho(ATALHO_GLOBAL_CAIXA)?,
            AcaoAtalho::GlobalFocarCaixa,
        )?;
        mapa.registrar_global(
            parsear_e_validar_atalho(ATALHO_GLOBAL_POR_TI)?,
            AcaoAtalho::GlobalAbrirPorTi,
        )?;

        let padroes_janela = [
            ("Ctrl+K", AcaoAtalho::PaletaGlobal),
            ("Ctrl+B", AcaoAtalho::AlternarRail),
            ("Ctrl+\\", AcaoAtalho::AlternarPainelLateral),
            ("Ctrl+J", AcaoAtalho::AbrirApps),
            ("Alt+N", AcaoAtalho::NovoPedido),
            ("Alt+T", AcaoAtalho::NovaAba),
            ("Alt+W", AcaoAtalho::FecharAba),
            ("Ctrl+L", AcaoAtalho::AlternarDestinoExecucao),
            ("F1", AcaoAtalho::MapaAtalhos),
        ];

        for (espec, acao) in padroes_janela {
            mapa.registrar_janela(parsear_e_validar_atalho(espec)?, acao)?;
        }

        Ok(mapa)
    }

    pub fn registrar_global(
        &mut self,
        atalho: AtalhoTeclado,
        acao: AcaoAtalho,
    ) -> Result<(), ErroDesktop> {
        validar_atalho_global(&atalho)?;
        self.globais.insert(atalho, acao);
        Ok(())
    }

    pub fn registrar_janela(
        &mut self,
        atalho: AtalhoTeclado,
        acao: AcaoAtalho,
    ) -> Result<(), ErroDesktop> {
        validar_atalho(&atalho)?;
        self.janela.insert(atalho, acao);
        Ok(())
    }

    /// Resolve um atalho global (sempre validado contra ABNT2; nunca dispara em `Ctrl+Alt+*`).
    pub fn resolver_global(&self, atalho: &AtalhoTeclado) -> Option<AcaoAtalho> {
        if validar_atalho_global(atalho).is_err() {
            return None;
        }
        self.globais.get(atalho).copied()
    }

    /// Resolve um atalho de janela respeitando a supressão automática em `Terminal` e
    /// `NavegadorAssumir` (`D-10`).
    pub fn resolver_janela(
        &self,
        atalho: &AtalhoTeclado,
        foco: FocoAtivoJanela,
    ) -> Option<AcaoAtalho> {
        if deve_suprimir_atalhos_janela(foco) {
            return None;
        }
        if validar_atalho(atalho).is_err() {
            return None;
        }
        self.janela.get(atalho).copied()
    }

    pub fn total_globais(&self) -> usize {
        self.globais.len()
    }

    pub fn total_janela(&self) -> usize {
        self.janela.len()
    }
}
