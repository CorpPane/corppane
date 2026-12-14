//! Catálogo oficial de modelos prontos de conectores MCP (sem OAuth de navegador).
//! Contém apenas servidores verificados via `initialize` e documentação oficial pública,
//! sem endereços privados, credenciais ou dados de terceiros.

use serde::{Deserialize, Serialize};

pub const CONFERIDO_EM: &str = "2026-11-21";

pub const CATEGORIAS: &[&str] = &[
    "Muitos aplicativos de uma vez",
    "Código e projetos",
    "Pagamentos",
    "Banco e infraestrutura",
    "Busca e raspagem",
    "Documentação",
    "Atendimento e gestão",
    "Produto e dados",
    "Endereço teu",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OndeSegredo {
    Cabecalho,
    Consulta,
    Caminho,
}

impl OndeSegredo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cabecalho => "cabecalho",
            Self::Consulta => "consulta",
            Self::Caminho => "caminho",
        }
    }

    pub fn parsear(s: &str) -> Option<Self> {
        match s {
            "cabecalho" => Some(Self::Cabecalho),
            "consulta" => Some(Self::Consulta),
            "caminho" => Some(Self::Caminho),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SegredoDoModelo {
    pub onde: OndeSegredo,
    pub nome: String,
    pub rotulo: String,
    pub onde_tirar: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opcional: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeloConector {
    pub id: String,
    pub nome: String,
    pub categoria: String,
    pub descricao: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_dica: Option<String>,
    pub segredos: Vec<SegredoDoModelo>,
    pub nota: String,
    pub doc: String,
    pub sonda: String,
}

fn bearer(rotulo: &str, onde_tirar: &str, opcional: bool) -> SegredoDoModelo {
    SegredoDoModelo {
        onde: OndeSegredo::Cabecalho,
        nome: "Authorization".to_owned(),
        rotulo: rotulo.to_owned(),
        onde_tirar: onde_tirar.to_owned(),
        opcional: if opcional { Some(true) } else { None },
    }
}

fn segredo(
    onde: OndeSegredo,
    nome: &str,
    rotulo: &str,
    onde_tirar: &str,
    opcional: bool,
) -> SegredoDoModelo {
    SegredoDoModelo {
        onde,
        nome: nome.to_owned(),
        rotulo: rotulo.to_owned(),
        onde_tirar: onde_tirar.to_owned(),
        opcional: if opcional { Some(true) } else { None },
    }
}

/// Retorna a lista completa dos 27 modelos oficiais de conectores conferidos.
pub fn catalogo() -> Vec<ModeloConector> {
    vec![
        // ---------- muitos aplicativos de uma vez
        ModeloConector {
            id: "composio".into(),
            nome: "Composio".into(),
            categoria: "Muitos aplicativos de uma vez".into(),
            descricao: "Um conector só dá busca e execução em mais de mil aplicativos (Gmail, Slack, Notion, HubSpot, Google Sheets…).".into(),
            url: "https://connect.composio.dev/mcp".into(),
            url_dica: None,
            segredos: vec![segredo(
                OndeSegredo::Cabecalho,
                "x-consumer-api-key",
                "Chave de consumidor (ck_…)",
                "Painel da Composio, em AI Clients: copie a consumer API key.",
                false,
            )],
            nota: "O agente procura a ferramenta com COMPOSIO_SEARCH_TOOLS e executa com COMPOSIO_MULTI_EXECUTE_TOOL; cada aplicativo é ligado uma vez no painel da Composio. São poucas ferramentas que fazem de tudo: no nível \"pedir aprovação\", toda execução espera o teu ok.".into(),
            doc: "https://docs.composio.dev/docs/composio-connect".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "zapier".into(),
            nome: "Zapier".into(),
            categoria: "Muitos aplicativos de uma vez".into(),
            descricao: "As ações que tu escolheu no teu servidor MCP da Zapier, em milhares de aplicativos.".into(),
            url: "https://mcp.zapier.com/api/v1/connect".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de conexão",
                "mcp.zapier.com, no teu servidor, em Connect: gere um connection token (vale só pra aquele servidor).",
                false,
            )],
            nota: "O que aparece aqui são as ações que tu ligou no servidor da Zapier, não o catálogo inteiro.".into(),
            doc: "https://docs.zapier.com/mcp/get-started/connect/other".into(),
            sonda: "credencial".into(),
        },
        // ---------- código e projetos
        ModeloConector {
            id: "github".into(),
            nome: "GitHub".into(),
            categoria: "Código e projetos".into(),
            descricao: "Repositórios, issues, pull requests, Actions e busca de código.".into(),
            url: "https://api.githubcopilot.com/mcp/".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token pessoal (PAT)",
                "GitHub, em Settings › Developer settings › Personal access tokens: prefira fine-grained, só com os repositórios e as permissões que o funcionário precisa.",
                false,
            )],
            nota: "Só leitura: troque o endereço por https://api.githubcopilot.com/mcp/readonly. Um grupo só de ferramentas: /mcp/x/issues, /mcp/x/repos (e /mcp/x/issues/readonly).".into(),
            doc: "https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "linear".into(),
            nome: "Linear".into(),
            categoria: "Código e projetos".into(),
            descricao: "Issues, projetos, ciclos e comentários do Linear.".into(),
            url: "https://mcp.linear.app/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Chave de API",
                "Linear, em Settings › Security & access › Personal API keys.",
                false,
            )],
            nota: "Só leitura: use https://mcp.linear.app/mcp/readonly, ou crie a chave só com a permissão Read.".into(),
            doc: "https://linear.app/docs/mcp".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "postman".into(),
            nome: "Postman".into(),
            categoria: "Código e projetos".into(),
            descricao: "Coleções, ambientes, workspaces e especificações de API do Postman.".into(),
            url: "https://mcp.postman.com/minimal".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Chave de API",
                "Postman, em Settings › API keys.",
                false,
            )],
            nota: "Três tamanhos de servidor: /minimal (o básico), /code e /mcp (tudo). Conta na Europa: https://mcp.eu.postman.com/minimal.".into(),
            doc: "https://github.com/postmanlabs/postman-mcp-server".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "huggingface".into(),
            nome: "Hugging Face".into(),
            categoria: "Código e projetos".into(),
            descricao: "Busca de modelos, datasets, Spaces, papers e da documentação do Hub.".into(),
            url: "https://huggingface.co/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de acesso",
                "huggingface.co/settings/tokens.",
                true,
            )],
            nota: "Sem token funciona como anônimo (leitura pública). As ferramentas extras (Jobs, Spaces, repositórios) se escolhem em huggingface.co/settings/mcp.".into(),
            doc: "https://github.com/huggingface/hf-mcp-server".into(),
            sonda: "aberto".into(),
        },
        // ---------- pagamentos
        ModeloConector {
            id: "stripe".into(),
            nome: "Stripe".into(),
            categoria: "Pagamentos".into(),
            descricao: "Clientes, cobranças, assinaturas, faturas, reembolsos e busca na documentação da Stripe.".into(),
            url: "https://mcp.stripe.com".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Chave de agente (agent API key)",
                "Stripe Dashboard, em Developers › API keys: crie uma chave de agente só com as permissões que o funcionário precisa.",
                false,
            )],
            nota: "A Stripe avisa que a partir de 11/01/2027 este servidor só aceita chave de agente (chave secreta inteira e chave restrita comum deixam de valer). Algumas ações (reembolso, enviar dinheiro) ainda pedem a tua confirmação no painel da Stripe.".into(),
            doc: "https://docs.stripe.com/mcp".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "mercadopago".into(),
            nome: "Mercado Pago".into(),
            categoria: "Pagamentos".into(),
            descricao: "Documentação e ferramentas de integração do Mercado Pago.".into(),
            url: "https://mcp.mercadopago.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Access Token",
                "Mercado Pago Developers, em Suas integrações › Detalhes da aplicação › Credenciais (de teste ou de produção).",
                false,
            )],
            nota: "Com Access Token (sem OAuth), as ferramentas de gestão de aplicações (application_list, create_application, get_credentials) não ficam disponíveis.".into(),
            doc: "https://www.mercadopago.com.br/developers/pt/docs/mcp-server/overview".into(),
            sonda: "credencial".into(),
        },
        // ---------- banco e infraestrutura
        ModeloConector {
            id: "supabase".into(),
            nome: "Supabase".into(),
            categoria: "Banco e infraestrutura".into(),
            descricao: "Projetos, tabelas, SQL, logs e documentação do Supabase.".into(),
            url: "https://mcp.supabase.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de acesso pessoal (PAT)",
                "supabase.com/dashboard/account/tokens.",
                false,
            )],
            nota: "Recomendado: acrescente ?project_ref=<id do projeto>&read_only=true ao endereço, pra prender o conector a um projeto e só ler.".into(),
            doc: "https://supabase.com/docs/guides/getting-started/mcp".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "neon".into(),
            nome: "Neon".into(),
            categoria: "Banco e infraestrutura".into(),
            descricao: "Projetos, branches e SQL nos bancos Postgres da Neon.".into(),
            url: "https://mcp.neon.tech/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Chave de API",
                "Console da Neon, em Account settings › API keys.",
                false,
            )],
            nota: "Só leitura: acrescente ?readonly=true ao endereço.".into(),
            doc: "https://neon.com/docs/ai/neon-mcp-server".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "cloudflare".into(),
            nome: "Cloudflare (API)".into(),
            categoria: "Banco e infraestrutura".into(),
            descricao: "O servidor único da API da Cloudflare: Workers, D1, KV, R2, DNS, analytics e o resto da conta.".into(),
            url: "https://mcp.cloudflare.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de API",
                "Painel da Cloudflare, em My Profile › API Tokens (token de usuário ou de conta), só com as permissões necessárias.",
                false,
            )],
            nota: "Os servidores antigos por produto (bindings, builds, observability, radar) estão descontinuados: a Cloudflare manda usar este.".into(),
            doc: "https://developers.cloudflare.com/agents/model-context-protocol/mcp-servers-for-cloudflare/".into(),
            sonda: "credencial".into(),
        },
        // ---------- busca e raspagem
        ModeloConector {
            id: "exa".into(),
            nome: "Exa".into(),
            categoria: "Busca e raspagem".into(),
            descricao: "Busca na web feita pra agentes, com leitura do conteúdo das páginas.".into(),
            url: "https://mcp.exa.ai/mcp".into(),
            url_dica: None,
            segredos: vec![segredo(
                OndeSegredo::Cabecalho,
                "x-api-key",
                "Chave de API",
                "dashboard.exa.ai, em API keys.",
                true,
            )],
            nota: "Sem chave dá pra buscar e ler páginas, com limite menor.".into(),
            doc: "https://docs.exa.ai/reference/exa-mcp".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "tavily".into(),
            nome: "Tavily".into(),
            categoria: "Busca e raspagem".into(),
            descricao: "Busca na web, extração de página, mapa e rastreio de site.".into(),
            url: "https://mcp.tavily.com/mcp/".into(),
            url_dica: None,
            segredos: vec![segredo(
                OndeSegredo::Consulta,
                "tavilyApiKey",
                "Chave de API",
                "app.tavily.com.",
                false,
            )],
            nota: "A chave vai como parâmetro do endereço (é o jeito documentado); aqui ela fica guardada cifrada e só entra na hora do pedido.".into(),
            doc: "https://docs.tavily.com/documentation/mcp".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "firecrawl".into(),
            nome: "Firecrawl".into(),
            categoria: "Busca e raspagem".into(),
            descricao: "Raspagem de página, rastreio de site, busca e extração estruturada.".into(),
            url: "https://mcp.firecrawl.dev/v2/mcp".into(),
            url_dica: None,
            segredos: vec![bearer("Chave de API", "firecrawl.dev/app/api-keys.", false)],
            nota: "O servidor responde à apresentação mesmo sem chave: se a chave estiver errada, o erro só aparece ao usar uma ferramenta.".into(),
            doc: "https://docs.firecrawl.dev/mcp-server".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "apify".into(),
            nome: "Apify".into(),
            categoria: "Busca e raspagem".into(),
            descricao: "Milhares de raspadores prontos (Actors) e os dados que eles guardam.".into(),
            url: "https://mcp.apify.com".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de API",
                "console.apify.com/account/integrations.",
                false,
            )],
            nota: "Pra escolher as ferramentas, acrescente ao endereço ?tools=actors,docs (a lista troca o conjunto padrão).".into(),
            doc: "https://docs.apify.com/platform/integrations/mcp".into(),
            sonda: "credencial".into(),
        },
        // ---------- documentação
        ModeloConector {
            id: "context7".into(),
            nome: "Context7".into(),
            categoria: "Documentação".into(),
            descricao: "Documentação atual de bibliotecas e frameworks, pela versão.".into(),
            url: "https://mcp.context7.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer("Chave de API", "context7.com/dashboard.", true)],
            nota: "Sem chave funciona, com limite menor.".into(),
            doc: "https://github.com/upstash/context7".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "deepwiki".into(),
            nome: "DeepWiki".into(),
            categoria: "Documentação".into(),
            descricao: "Perguntas e leitura da documentação gerada de qualquer repositório público do GitHub.".into(),
            url: "https://mcp.deepwiki.com/mcp".into(),
            url_dica: None,
            segredos: Vec::new(),
            nota: "Aberto, sem credencial. Só repositório público.".into(),
            doc: "https://docs.devin.ai/work-with-devin/deepwiki-mcp".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "cloudflare-docs".into(),
            nome: "Cloudflare (documentação)".into(),
            categoria: "Documentação".into(),
            descricao: "Busca na documentação da Cloudflare.".into(),
            url: "https://docs.mcp.cloudflare.com/mcp".into(),
            url_dica: None,
            segredos: Vec::new(),
            nota: "Respondeu à apresentação sem credencial. Só consulta documentação: não mexe em conta nenhuma.".into(),
            doc: "https://developers.cloudflare.com/agents/model-context-protocol/mcp-servers-for-cloudflare/".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "microsoft-learn".into(),
            nome: "Microsoft Learn".into(),
            categoria: "Documentação".into(),
            descricao: "Busca na documentação oficial da Microsoft, leitura do artigo inteiro e exemplos de código.".into(),
            url: "https://learn.microsoft.com/api/mcp".into(),
            url_dica: None,
            segredos: Vec::new(),
            nota: "Aberto e sem custo, segundo a Microsoft.".into(),
            doc: "https://learn.microsoft.com/en-us/training/support/mcp".into(),
            sonda: "aberto".into(),
        },
        ModeloConector {
            id: "aws-knowledge".into(),
            nome: "AWS (documentação)".into(),
            categoria: "Documentação".into(),
            descricao: "Busca e leitura da documentação da AWS, lista de regiões e o que existe em cada uma.".into(),
            url: "https://knowledge-mcp.global.api.aws".into(),
            url_dica: None,
            segredos: Vec::new(),
            nota: "Aberto, sem conta da AWS, com limite de uso.".into(),
            doc: "https://awslabs.github.io/mcp/servers/aws-knowledge-mcp-server".into(),
            sonda: "aberto".into(),
        },
        // ---------- atendimento e gestão
        ModeloConector {
            id: "intercom".into(),
            nome: "Intercom".into(),
            categoria: "Atendimento e gestão".into(),
            descricao: "Conversas, contatos e empresas do Intercom.".into(),
            url: "https://mcp.intercom.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de acesso",
                "Intercom Developer Hub, na tua app, em Authentication: o token precisa dos escopos que as ferramentas pedem.",
                false,
            )],
            nota: "Workspace hospedado na Europa: https://mcp.eu.intercom.com/mcp. Na Austrália ainda não há. As ferramentas do Fin Operator só existem por OAuth.".into(),
            doc: "https://developers.intercom.com/docs/guides/mcp".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "monday".into(),
            nome: "monday.com".into(),
            categoria: "Atendimento e gestão".into(),
            descricao: "Quadros, itens, colunas e atualizações do monday.com.".into(),
            url: "https://mcp.monday.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Token de API pessoal",
                "monday.com, na foto do perfil › Developers › My access tokens.",
                false,
            )],
            nota: "A monday indica o token pessoal pra uso individual e pra cliente que não faz OAuth.".into(),
            doc: "https://developer.monday.com/api-reference/docs/mcp-api-token".into(),
            sonda: "credencial".into(),
        },
        ModeloConector {
            id: "notion".into(),
            nome: "Notion".into(),
            categoria: "Atendimento e gestão".into(),
            descricao: "Páginas, bancos de dados e busca no workspace do Notion.".into(),
            url: "https://mcp.notion.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "MCP token",
                "Notion, no Developer portal: New MCP token (só quem é dono do workspace cria).",
                false,
            )],
            nota: "Só nos planos Business e Enterprise. Nos outros, o Notion MCP só entra por OAuth com navegador, que este app não faz.".into(),
            doc: "https://developers.notion.com/docs/get-started-with-mcp".into(),
            sonda: "credencial".into(),
        },
        // ---------- produto e dados
        ModeloConector {
            id: "posthog".into(),
            nome: "PostHog".into(),
            categoria: "Produto e dados".into(),
            descricao: "Eventos, insights, feature flags, experimentos e erros do PostHog.".into(),
            url: "https://mcp.posthog.com/mcp".into(),
            url_dica: None,
            segredos: vec![bearer(
                "Chave de API pessoal",
                "PostHog, em Settings › Personal API keys, com o preset \"MCP Server\".",
                false,
            )],
            nota: "A chave do preset fica presa a um projeto. O servidor escolhe a região (EUA ou Europa) pela conta.".into(),
            doc: "https://posthog.com/docs/model-context-protocol".into(),
            sonda: "credencial".into(),
        },
        // ---------- endereço teu
        ModeloConector {
            id: "cloudflare-portal".into(),
            nome: "Portal MCP da Cloudflare (Zero Trust)".into(),
            categoria: "Endereço teu".into(),
            descricao: "Um portal teu que junta vários servidores MCP atrás de um endereço só, protegido pelo Cloudflare Access.".into(),
            url: String::new(),
            url_dica: Some("https://<subdomínio>.<teu domínio>/mcp".into()),
            segredos: vec![
                segredo(
                    OndeSegredo::Cabecalho,
                    "CF-Access-Client-Id",
                    "Client ID do service token",
                    "Cloudflare One, em Access controls › Service credentials › Service Tokens.",
                    false,
                ),
                segredo(
                    OndeSegredo::Cabecalho,
                    "CF-Access-Client-Secret",
                    "Client Secret do service token",
                    "Aparece uma vez só, na criação do service token.",
                    false,
                ),
            ],
            nota: "A política do Access tem que deixar o service token entrar no portal e em cada servidor ligado a ele; servidor que exige o login de uma pessoa fica de fora da sessão do token.".into(),
            doc: "https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/".into(),
            sonda: String::new(),
        },
        ModeloConector {
            id: "n8n".into(),
            nome: "n8n".into(),
            categoria: "Endereço teu".into(),
            descricao: "Um workflow do teu n8n que expõe ferramentas pelo nó MCP Server Trigger.".into(),
            url: String::new(),
            url_dica: Some("https://<teu n8n>/mcp/<caminho do nó>".into()),
            segredos: vec![bearer(
                "Token (Bearer auth do nó)",
                "No nó MCP Server Trigger, em Authentication, escolha Bearer auth e crie a credencial.",
                true,
            )],
            nota: "Use o endereço de produção do nó (o workflow precisa estar publicado), no modo Streamable HTTP: o nó também fala o transporte antigo (SSE), que este app não usa.".into(),
            doc: "https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-langchain.mcptrigger/".into(),
            sonda: String::new(),
        },
        ModeloConector {
            id: "proprio".into(),
            nome: "Endereço próprio".into(),
            categoria: "Endereço teu".into(),
            descricao: "Qualquer servidor MCP por HTTP (streamable): o de um serviço que não está na lista, ou o teu.".into(),
            url: String::new(),
            url_dica: Some("https://exemplo.com/mcp".into()),
            segredos: Vec::new(),
            nota: "Só https e só servidor de fora desta máquina. O token entra como segredo: no cabeçalho, num parâmetro do endereço ou no caminho (com o marcador {segredo} no ponto certo).".into(),
            doc: "https://modelcontextprotocol.io/specification/2025-06-18/basic/transports".into(),
            sonda: String::new(),
        },
    ]
}

pub fn buscar_modelo_catalogo(id: &str) -> Option<ModeloConector> {
    catalogo().into_iter().find(|m| m.id == id)
}

pub fn modelo_existe_no_catalogo(id: &str) -> bool {
    !id.is_empty() && catalogo().iter().any(|m| m.id == id)
}
