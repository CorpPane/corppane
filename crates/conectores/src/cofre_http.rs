//! Chamada HTTP intermediada pelo cofre e pedido de chave, para o modo código (`orq.http` e
//! `orq.chave.pedir`).
//!
//! O agente diz qual item do cofre usar e para qual URL; o servidor abre o item só se a origem
//! da URL estiver nos `alvos` dele (migração 084), põe o valor no cabeçalho, faz a requisição sem
//! seguir redirecionamento (a chave nunca vai a outro host) e devolve a resposta com o valor
//! redigido (cru, sem prefixo, base64, URL e hex). O valor nunca volta ao script.

use nucleo_arquivos_eventos::c5::repositorio::{
    CampoDeclaradoChave, DeclaracaoPedidoChave, PedidoCriarChaveSolicitacao, SaidaItemCofre,
    TipoItemCofre, UsoItemCofre, UsuarioItemCofre,
};
use nucleo_fundacao::ssrf::{
    ConectorTransporte, EsquemaHttp, OpcoesPostHttp, ResolvedorDns, requisitar_http_seguro_com,
    validar_url_sintaxe,
};
use zeroize::Zeroize;

use super::*;

/// Teto do corpo enviado por `orq.http`.
pub const MAX_CORPO_HTTP_COFRE: usize = 64 * 1024;
/// Teto de leitura da resposta de `orq.http` (o retorno do script ainda passa pelo teto do modo código).
pub const MAX_RESPOSTA_HTTP_COFRE: usize = 256 * 1024;
/// Máximo de cabeçalhos extras (sem segredo) que o script pode mandar.
pub const MAX_CABECALHOS_HTTP_COFRE: usize = 8;
/// Área usada quando a conversa não tem área: só casa com item sem área.
pub const AREA_SEM_AREA: &str = "_sem_area";

/// Transporte das chamadas intermediadas: DNS fixado e conexão (TLS no servidor).
#[derive(Clone)]
pub struct TransporteHttpCofre {
    pub dns: Arc<dyn ResolvedorDns>,
    pub conector: Arc<dyn ConectorTransporte>,
}

/// Argumentos de `orq.http(...)`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoHttpCofre {
    pub url: String,
    /// Nome do item do cofre.
    pub chave: String,
    #[serde(default)]
    pub metodo: Option<String>,
    /// Cabeçalho que leva o valor (padrão `Authorization`).
    #[serde(default)]
    pub cabecalho: Option<String>,
    /// Texto antes do valor (padrão `Bearer ` em `Authorization`, vazio nos outros).
    #[serde(default)]
    pub prefixo: Option<String>,
    /// Corpo: texto vai como está; outro JSON vai serializado.
    #[serde(default)]
    pub corpo: Option<Value>,
    /// `Content-Type` do corpo (padrão `application/json`).
    #[serde(default)]
    pub tipo: Option<String>,
    /// Cabeçalhos sem segredo.
    #[serde(default)]
    pub cabecalhos: Option<BTreeMap<String, String>>,
}

/// Argumentos de `orq.chave.pedir(...)`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoChaveAgente {
    pub nome: String,
    pub servico: String,
    pub pra: String,
    #[serde(default)]
    pub onde: Option<String>,
    #[serde(default)]
    pub tipo: Option<TipoItemCofre>,
    #[serde(default)]
    pub uso: Option<UsoItemCofre>,
    #[serde(default)]
    pub alvos: Option<Vec<String>>,
    #[serde(default)]
    pub campos: Option<Vec<CampoDeclaradoChave>>,
}

/// Argumentos de `orq.chave.buscar_proton(...)`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoBuscarProtonAgente {
    pub termo: String,
    #[serde(default)]
    pub limite: Option<usize>,
}

fn agora_segundos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl ServicoConectores {
    /// Liga o transporte de `orq.http`. Sem ele a chamada responde 501.
    pub fn com_transporte_http(
        mut self,
        dns: Arc<dyn ResolvedorDns>,
        conector: Arc<dyn ConectorTransporte>,
    ) -> Self {
        self.http_cofre = Some(TransporteHttpCofre { dns, conector });
        self
    }

    /// Área da conversa (`conversas.area_trabalho`); vazia vira `AREA_SEM_AREA`.
    pub(crate) async fn area_da_conversa(&self, conversa_id: i64) -> Result<String, Recusa> {
        let area: Option<String> =
            sqlx::query_scalar("SELECT area_trabalho FROM conversas WHERE id = ?1")
                .bind(conversa_id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        Ok(area
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| AREA_SEM_AREA.to_owned()))
    }

    /// O id da conta (`auth_contas.pessoa`) do e-mail da conversa: é ele que o cofre grava em
    /// `chaves_cofre.dono_ou_app_id`, `cofre_concessoes.a_quem_id` e `chaves_pedidos.pessoa_alvo`
    /// (a casca usa `pessoa`, que pode diferir do e-mail). Sem conta com esse e-mail, vale o
    /// próprio e-mail (instalação em que os dois são iguais).
    pub(crate) async fn pessoa_da_conta(&self, email: &str) -> Result<String, Recusa> {
        let email = email.trim().to_ascii_lowercase();
        let pessoa: Option<String> = sqlx::query_scalar(
            "SELECT pessoa FROM auth_contas WHERE email = ?1 COLLATE NOCASE LIMIT 1",
        )
        .bind(&email)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        Ok(pessoa.filter(|p| !p.trim().is_empty()).unwrap_or(email))
    }

    async fn usuario_item(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
    ) -> Result<UsuarioItemCofre, Recusa> {
        if conversa.email != pessoa.email {
            return Err(Recusa::proibido("Esta conversa pertence a outra pessoa."));
        }
        Ok(UsuarioItemCofre {
            pessoa: self.pessoa_da_conta(&pessoa.email).await?,
            funcionario_id: conversa.funcionario_id.filter(|f| *f > 0),
            area_id: self.area_da_conversa(conversa.id).await?,
        })
    }

    /// `orq.http`: requisição com um item do cofre no cabeçalho, sem o valor passar pelo agente.
    /// Devolve `{ status, tipo, corpo | dados, _fonte: "http:<host>" }`.
    pub async fn http_intermediado(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        pedido: PedidoHttpCofre,
    ) -> Result<Value, Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let Some(transporte) = self.http_cofre.clone() else {
            return Err(Recusa::nova(
                501,
                "Chamada HTTP pelo cofre indisponível neste servidor.",
            ));
        };
        let metodo = pedido
            .metodo
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let url = pedido.url.trim().to_owned();
        let validada = validar_url_sintaxe(&url)?;
        if validada.esquema != EsquemaHttp::Https {
            return Err(Recusa::entrada_invalida(
                "orq.http só chama endereço https://.",
            ));
        }
        let fonte = format!("http:{}", validada.host);
        let cabecalho = pedido
            .cabecalho
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .unwrap_or("Authorization")
            .to_owned();
        let prefixo = match pedido.prefixo {
            Some(p) => p,
            None if cabecalho.eq_ignore_ascii_case("authorization") => "Bearer ".to_owned(),
            None => String::new(),
        };
        if prefixo.chars().count() > 20 || prefixo.chars().any(char::is_control) {
            return Err(Recusa::entrada_invalida(
                "prefixo tem de ter até 20 caracteres, sem controle.",
            ));
        }
        let extras = pedido.cabecalhos.unwrap_or_default();
        if extras.len() > MAX_CABECALHOS_HTTP_COFRE {
            return Err(Recusa::entrada_invalida(format!(
                "Até {MAX_CABECALHOS_HTTP_COFRE} cabeçalhos extras."
            )));
        }
        if extras
            .keys()
            .any(|k| k.trim().eq_ignore_ascii_case(&cabecalho))
        {
            return Err(Recusa::entrada_invalida(
                "O cabeçalho da chave não pode vir também em cabecalhos.",
            ));
        }
        let corpo: Vec<u8> = match pedido.corpo {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(s)) => s.into_bytes(),
            Some(outro) => serde_json::to_vec(&outro)
                .map_err(|e| Recusa::entrada_invalida(format!("corpo inválido: {e}")))?,
        };
        if corpo.len() > MAX_CORPO_HTTP_COFRE {
            return Err(Recusa::nova(
                413,
                format!("O corpo passa de {MAX_CORPO_HTTP_COFRE} bytes."),
            ));
        }

        let repo = self.repo_c5();
        let aberto = repo
            .abrir_item_para_saida(
                &self.cofre,
                &usuario,
                &pedido.chave,
                &SaidaItemCofre::Intermediado { url: url.clone() },
                agora_segundos(),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        let mut redator = RedatorSegredos::novo();
        registrar_segredo_e_variantes_incluso_curto(
            &mut redator,
            &aberto.item.nome,
            aberto.valor.as_str(),
        );

        let mut cabecalhos_extras: Vec<(String, String)> = extras
            .into_iter()
            .map(|(k, v)| (k.trim().to_owned(), v))
            .collect();
        cabecalhos_extras.push((cabecalho, format!("{prefixo}{}", aberto.valor.as_str())));
        drop(aberto);
        let mut opc = OpcoesPostHttp {
            max_bytes_resposta: MAX_RESPOSTA_HTTP_COFRE,
            timeout_ms: 15_000,
            content_type: pedido
                .tipo
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or("application/json")
                .to_owned(),
            cabecalhos_extras,
            ..OpcoesPostHttp::default()
        };
        let resposta = requisitar_http_seguro_com(
            &metodo,
            &url,
            &corpo,
            &opc,
            transporte.dns.as_ref(),
            transporte.conector.as_ref(),
        )
        .await;
        for (_, v) in &mut opc.cabecalhos_extras {
            v.zeroize();
        }
        let resposta = resposta.map_err(|mut e| {
            e.mensagem = redator.redigir_texto_cow(&e.mensagem).into_owned();
            e
        })?;

        let texto_bruto = String::from_utf8_lossy(&resposta.corpo);
        let mut saida = Map::new();
        saida.insert("status".to_owned(), json!(resposta.status));
        saida.insert("tipo".to_owned(), json!(resposta.content_type));
        let eh_json = resposta.content_type.to_ascii_lowercase().contains("json");
        match serde_json::from_str::<Value>(&texto_bruto) {
            Ok(mut dados) => {
                let mudou = redator.redigir_json(&mut dados);
                if eh_json {
                    saida.insert("dados".to_owned(), dados);
                } else {
                    let corpo_redigido = if mudou {
                        serde_json::to_string(&dados).unwrap_or_else(|_| {
                            redator.redigir_texto_cow(&texto_bruto).into_owned()
                        })
                    } else {
                        redator.redigir_texto_cow(&texto_bruto).into_owned()
                    };
                    saida.insert("corpo".to_owned(), Value::String(corpo_redigido));
                }
            }
            Err(_) => {
                let corpo_redigido = redator.redigir_texto_cow(&texto_bruto).into_owned();
                saida.insert("corpo".to_owned(), Value::String(corpo_redigido));
            }
        }
        if (300..400).contains(&resposta.status) {
            saida.insert(
                "aviso".to_owned(),
                json!("O endereço respondeu com redirecionamento; o cofre não segue para não levar a chave a outro lugar."),
            );
        }
        saida.insert("_fonte".to_owned(), Value::String(fonte));
        Ok(Value::Object(saida))
    }

    /// `orq-chave NOME -- comando` (F12): abre o item para o ambiente de um processo do agente.
    /// Só item com `uso = processo`, liberado para a conversa (pessoa, funcionário e área);
    /// `executavel` é só o nome (vai à auditoria como `processo:<executável>`). O valor volta
    /// ao motor, que o põe no ambiente do filho e redige a saída.
    pub async fn abrir_para_processo(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        nome: &str,
        executavel: &str,
    ) -> Result<zeroize::Zeroizing<String>, Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let repo = self.repo_c5();
        let aberto = repo
            .abrir_item_para_saida(
                &self.cofre,
                &usuario,
                nome,
                &SaidaItemCofre::Processo {
                    executavel: executavel.to_owned(),
                },
                agora_segundos(),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok(zeroize::Zeroizing::new(aberto.valor.as_str().to_owned()))
    }

    /// Leo: abre um item para o login humano de uma CLI num nó (`gh auth login --with-token`),
    /// pedido pela pessoa na tela (Config › Agentes). O dono de item pessoal `api`/`env` (ou
    /// administrador em item `time`/`restrito` liberado) pode usá-lo mesmo com `uso = intermediado`;
    /// terceiros continuam precisando de `uso = processo`, e `senha`/`oauth` são sempre recusados.
    /// Auditado sem valor como `login_cli:<executável>`, sem alterar a trava dos agentes.
    pub async fn abrir_para_cli(
        &self,
        pessoa: &str,
        eh_admin: bool,
        nome: &str,
        executavel: &str,
    ) -> Result<zeroize::Zeroizing<String>, Recusa> {
        let usuario = UsuarioItemCofre {
            pessoa: pessoa.trim().to_owned(),
            funcionario_id: None,
            area_id: AREA_SEM_AREA.to_owned(),
        };
        let repo = self.repo_c5();
        let aberto = repo
            .abrir_item_para_login_cli(
                &self.cofre,
                &usuario,
                eh_admin,
                nome,
                executavel,
                agora_segundos(),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok(zeroize::Zeroizing::new(aberto.valor.as_str().to_owned()))
    }

    /// `orq.chave.pedir`: pede à pessoa da conversa que cadastre um item; o pedido aparece na
    /// tela de chaves e o valor nunca volta ao agente. Se houver cofre Proton Pass ativo com item
    /// compatível por metadado (zero segredos), devolve `sugestoes_proton` para a pessoa vincular.
    pub async fn pedir_chave_pelo_agente(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        pedido: PedidoChaveAgente,
    ) -> Result<Value, Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let agente = if conversa.agente.trim().is_empty() {
            "agente".to_owned()
        } else {
            conversa.agente.trim().to_owned()
        };
        let pessoa_alvo = usuario.pessoa.clone();
        let nome_q = pedido.nome.clone();
        let servico_q = pedido.servico.clone();
        let onde_q = pedido.onde.clone();
        let pra_q = pedido.pra.clone();
        let repo = self.repo_c5();
        let declaracao = DeclaracaoPedidoChave {
            tipo: pedido.tipo.unwrap_or_default(),
            uso: pedido.uso.unwrap_or_default(),
            alvos: pedido.alvos.unwrap_or_default(),
            campos: pedido.campos.unwrap_or_default(),
        };
        let criado = repo
            .criar_pedido_chave_com_declaracao(
                &PedidoCriarChaveSolicitacao {
                    pessoa_alvo: usuario.pessoa,
                    sessao_id: format!("conversa:{}", conversa.id),
                    agente,
                    nome: pedido.nome,
                    servico: pedido.servico,
                    pra: pedido.pra,
                    onde: pedido.onde,
                    app_slug: None,
                },
                &declaracao,
                agora_segundos(),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        let sugestoes_proton = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            repo.sugerir_itens_proton_para_pedido(
                &self.cofre,
                &pessoa_alvo,
                &nome_q,
                &servico_q,
                onde_q.as_deref(),
                &pra_q,
                5,
            ),
        )
        .await
        .unwrap_or_default();
        let aviso = if sugestoes_proton.is_empty() {
            "A pessoa vê o pedido na tela de chaves (e dentro da dúvida) com os campos declarados. Quando ela cadastrar, use orq.http ou preencher_cofre com este nome; nenhum valor volta para o agente."
                .to_owned()
        } else {
            "A pessoa vê o pedido na tela de chaves e já foram encontrados itens compatíveis no Proton Pass (veja sugestoes_proton, somente metadados). Cite a referencia_sugerida para ela vincular todos os campos com 1 clique."
                .to_owned()
        };
        let mut resp = json!({
            "pedido": criado.id,
            "nome": criado.nome,
            "tipo": criado.tipo.as_str(),
            "uso": criado.uso.as_str(),
            "alvos": criado.alvos,
            "campos": criado.campos,
            "estado": criado.estado,
            "expira_em": criado.expira_em,
            "aviso": aviso,
        });
        if !sugestoes_proton.is_empty()
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("sugestoes_proton".to_owned(), json!(sugestoes_proton));
        }
        Ok(resp)
    }

    /// `orq.chave.buscar_proton({ termo, limite? })`: busca somente METADADOS (títulos, cofres,
    /// URLs, nomes de campos e referência `pass://` sugerida — ZERO segredos) nos cofres
    /// Proton Pass ativos visíveis para a pessoa da conversa.
    pub async fn buscar_proton_para_agente(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        pedido: PedidoBuscarProtonAgente,
    ) -> Result<Value, Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let repo = self.repo_c5();
        let itens = repo
            .buscar_itens_proton_para_agente(
                &self.cofre,
                &usuario.pessoa,
                &pedido.termo,
                pedido.limite.unwrap_or(5),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok(json!({
            "itens": itens,
            "total": itens.len(),
            "aviso": "Somente metadados (zero segredos). Para usar um item, peça à pessoa via orq.chave.pedir citando a referencia_sugerida para ela vincular no cofre.",
        }))
    }

    /// `orq.chave.listar()`: devolve somente metadados (nome, tipo, uso, alvos — zero valores)
    /// dos itens do cofre liberados para o agente nesta área.
    pub async fn listar_chaves_para_agente(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
    ) -> Result<Value, Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let repo = self.repo_c5();
        let itens = repo
            .listar_itens_para_agente(&usuario, agora_segundos())
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok(json!({ "chaves": itens, "total": itens.len() }))
    }

    /// Abre um item `tipo = senha` do cofre (local ou Proton Pass) exclusivamente para envio
    /// intermediado à extensão Chrome (`preencher_cofre`). Devolve `(nome, valor, alvos)`.
    pub async fn abrir_senha_para_navegador(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        nome: &str,
        url_ou_origem: Option<&str>,
    ) -> Result<(String, zeroize::Zeroizing<String>, Vec<String>), Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let repo = self.repo_c5();
        let aberto = repo
            .abrir_senha_para_navegador(&self.cofre, &usuario, nome, url_ou_origem, agora_segundos())
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok((aberto.item.nome, aberto.valor, aberto.item.alvos))
    }

    /// Abre um ou mais campos (`usuario`, `senha`, `totp`, etc.) de um item `tipo = senha` do
    /// cofre exclusivamente para envio intermediado à extensão Chrome (`preencher_cofre`).
    pub async fn abrir_login_para_navegador(
        &self,
        pessoa: &PessoaConector,
        conversa: &ConversaConector,
        nome: &str,
        url_ou_origem: Option<&str>,
        campo: Option<&str>,
    ) -> Result<(String, BTreeMap<String, zeroize::Zeroizing<String>>, Vec<String>), Recusa> {
        let usuario = self.usuario_item(pessoa, conversa).await?;
        let repo = self.repo_c5();
        let aberto = repo
            .abrir_login_para_navegador(
                &self.cofre,
                &usuario,
                nome,
                url_ou_origem,
                campo,
                agora_segundos(),
            )
            .await
            .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
        Ok((aberto.item.nome, aberto.campos, aberto.item.alvos))
    }
}

impl ServicoConectores {
    /// Re-cifra até `limite` pacotes de segredos de conector (`conectores.segredos`, formato
    /// `v2`) para a versão ativa da chave-mestra, no escopo da origem de cada um. O legado `v1`
    /// fica como está (abre pelo caminho antigo e é regravado quando a pessoa salva o conector).
    pub async fn recifrar_lote_conectores(
        &self,
        limite: u32,
    ) -> Result<nucleo_arquivos_eventos::c5::repositorio::ResumoRecifra, Recusa> {
        let mut r = nucleo_arquivos_eventos::c5::repositorio::ResumoRecifra::default();
        let Some(ativa) = self.cofre.versao_ativa() else {
            return Ok(r);
        };
        let padrao = format!("v2:{ativa}:%");
        let linhas: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT id, url, segredos FROM conectores \
              WHERE segredos LIKE 'v2:%' AND segredos NOT LIKE ?1 \
              ORDER BY random() LIMIT ?2",
        )
        .bind(&padrao)
        .bind(i64::from(limite))
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        for (id, url, velho) in linhas {
            let origem = origem_de(&url);
            if origem.is_empty() {
                r.falhas += 1;
                continue;
            }
            match self
                .cofre
                .recifrar_no_escopo(&escopo_cofre_conector(&origem), &velho)
            {
                Ok(Some(novo)) => {
                    let feito = sqlx::query(
                        "UPDATE conectores SET segredos = ?1 WHERE id = ?2 AND segredos = ?3",
                    )
                    .bind(&novo)
                    .bind(id)
                    .bind(&velho)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    r.recifrados += feito.rows_affected();
                }
                Ok(None) => {}
                Err(_) => r.falhas += 1,
            }
        }
        let faltam: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conectores WHERE segredos LIKE 'v2:%' AND segredos NOT LIKE ?1",
        )
        .bind(&padrao)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        r.faltam = u64::try_from(faltam).unwrap_or(0);
        Ok(r)
    }
}
