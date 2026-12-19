//! I-2·0: configuração das fatias da I-2 (`[cadernos.<módulo>]` no `servico.toml`).
//!
//! **Congelado depois da fatia zero** (PLANO-I2 §3.2, item 4): cada fatia mexe só na
//! `ConfigCn` do próprio arquivo, sempre com `#[serde(default)]` em todo campo, e preenche o
//! `conferir()` dela. Este arquivo só junta e confere.

#![forbid(unsafe_code)]

use serde::Deserialize;

/// Uma subconfiguração por módulo da I-2. Tudo opcional: sem `[cadernos]`, vale o padrão.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigCadernos {
    pub c3_pessoas: crate::c3_pessoas::ConfigC3Pessoas,
    pub c3_conta: crate::c3_conta::ConfigC3Conta,
    pub c3_admin: crate::c3_admin::ConfigC3Admin,
    pub c4_apps: crate::c4_apps::ConfigC4Apps,
    pub c4_ponte: crate::c4_ponte::ConfigC4Ponte,
    /// F4: plugins de nível 3 (processo no servidor). Nasce desligado.
    pub c4_plugins_n3: crate::c4_plugins_n3::ConfigC4PluginsN3,
    pub c5_conteudo: crate::c5_conteudo::ConfigC5Conteudo,
    pub c5_cofres: crate::c5_cofres::ConfigC5Cofres,
    pub c5_ditado: crate::c5_ditado::ConfigC5Ditado,
    pub c5_versoes: crate::c5_versoes::ConfigC5Versoes,
    pub c6_agenda: crate::c6_agenda::ConfigC6Agenda,
    pub c6_avisos: crate::c6_avisos::ConfigC6Avisos,
    pub c7_conexoes: crate::c7_conexoes::ConfigC7Conexoes,
    pub c7_extensao: crate::c7_extensao::ConfigC7Extensao,
    pub c8_instalacao: crate::c8_instalacao::ConfigC8Instalacao,
    pub c11_rede: crate::c11_rede::ConfigC11Rede,
    /// Z1 (F1, F9): IP do cliente atrás de proxy confiável e `Origin` da extensão Chrome.
    pub ip_cliente: crate::seguranca::ConfigIpCliente,
    /// MCP do núcleo: `catalogo = "completo"` (padrão) ou `"indice"` (modo código).
    pub mcp: ConfigCadernoMcp,
    /// Borda de rede: portão do Cloudflare Access na entrada do portal.
    pub borda: crate::borda_access::ConfigBorda,
}

/// `[cadernos.mcp]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigCadernoMcp {
    /// `"completo"`: o `tools/list` anuncia todas as `orq_*`. `"indice"`: só as que o modo
    /// código não alcança e a entrada dele (`orq_codigo`, `orq_conectores`); o resto segue
    /// pelo script. Vazio = completo.
    pub catalogo: String,
}

impl ConfigCadernoMcp {
    pub fn conferir(&self) -> Result<(), String> {
        if self.catalogo.trim().is_empty()
            || nucleo_mcp::mcp::CatalogoMcp::do_texto(&self.catalogo).is_some()
        {
            Ok(())
        } else {
            Err("catalogo: use \"completo\", \"indice\" ou \"compacto\".".to_owned())
        }
    }

    pub fn catalogo(&self) -> nucleo_mcp::mcp::CatalogoMcp {
        nucleo_mcp::mcp::CatalogoMcp::do_texto(&self.catalogo).unwrap_or_default()
    }
}

impl ConfigCadernos {
    /// Confere cada subconfiguração; o erro diz qual (`cadernos.<módulo>: …`).
    pub fn conferir(&self) -> Result<(), String> {
        let com = |m: &str, r: Result<(), String>| r.map_err(|e| format!("cadernos.{m}: {e}"));
        com("c3_pessoas", self.c3_pessoas.conferir())?;
        com("c3_conta", self.c3_conta.conferir())?;
        com("c3_admin", self.c3_admin.conferir())?;
        com("c4_apps", self.c4_apps.conferir())?;
        com("c4_ponte", self.c4_ponte.conferir())?;
        com("c4_plugins_n3", self.c4_plugins_n3.conferir())?;
        com("c5_conteudo", self.c5_conteudo.conferir())?;
        com("c5_cofres", self.c5_cofres.conferir())?;
        com("c5_ditado", self.c5_ditado.conferir())?;
        com("c5_versoes", self.c5_versoes.conferir())?;
        com("c6_agenda", self.c6_agenda.conferir())?;
        com("c6_avisos", self.c6_avisos.conferir())?;
        com("c7_conexoes", self.c7_conexoes.conferir())?;
        com("c7_extensao", self.c7_extensao.conferir())?;
        com("c8_instalacao", self.c8_instalacao.conferir())?;
        com("c11_rede", self.c11_rede.conferir())?;
        com("ip_cliente", self.ip_cliente.conferir())?;
        com("mcp", self.mcp.conferir())?;
        com("borda", self.borda.conferir())?;
        Ok(())
    }
}

#[cfg(test)]
mod testes {
    use super::ConfigCadernos;

    #[test]
    fn padrao_confere_e_chave_desconhecida_recusa() {
        assert!(ConfigCadernos::default().conferir().is_ok());
        assert!(!ConfigCadernos::default().c4_plugins_n3.ligado);
        let r: Result<ConfigCadernos, _> = toml::from_str("[c4_plugins_n3]\nligado = true\n");
        assert!(r.is_ok_and(|c| c.c4_plugins_n3.ligado));
        let r: Result<ConfigCadernos, _> = toml::from_str("[c6_agenda]\n");
        assert!(r.is_ok(), "{r:?}");
        let r: Result<ConfigCadernos, _> = toml::from_str("[c99]\n");
        assert!(r.is_err(), "módulo desconhecido deveria ser recusado");
        let r: Result<ConfigCadernos, _> = toml::from_str("[c6_agenda]\ninventado = 1\n");
        assert!(r.is_err(), "campo desconhecido deveria ser recusado");
    }

    #[test]
    fn catalogo_do_mcp() -> Result<(), toml::de::Error> {
        use nucleo_mcp::mcp::CatalogoMcp;
        assert_eq!(
            ConfigCadernos::default().mcp.catalogo(),
            CatalogoMcp::Completo
        );
        let c: ConfigCadernos = toml::from_str("[mcp]\ncatalogo = \"indice\"\n")?;
        assert!(c.conferir().is_ok());
        assert_eq!(c.mcp.catalogo(), CatalogoMcp::Indice);
        let c: ConfigCadernos = toml::from_str("[mcp]\ncatalogo = \"metade\"\n")?;
        assert!(
            c.conferir().is_err(),
            "valor fora da lista deveria ser recusado"
        );
        Ok(())
    }
}
