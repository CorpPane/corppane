# Shell rápido: usuário do sistema por área (desenho, não implementado)

Estado em 09/12/2026. O comando externo do shell rápido roda no executor confinado
(`crates/shell-rapido/src/confinado.rs`): Landlock ABI v4, filtro seccomp, `setsid`,
rlimits e ambiente zerado. Ele roda com o **mesmo usuário** do `servico`. Este documento
desenha o próximo passo, que fecha o que o confinamento atual só segura de forma grosseira.
Nada aqui foi implementado, e o shell rápido segue desligado por padrão.

## O que falta fechar hoje

1. **Sinal a processo nascido depois do executor.** O filtro deixa sinal para pid `>= P`
   (`P` é o executor) para `kill $!` funcionar. Um processo de fora com o mesmo usuário e
   nascido depois de `P` (outro executor, de outra área) ainda recebe sinal.
2. **Teto pela árvore inteira.** `RLIMIT_DATA` e `RLIMIT_CPU` valem por processo. Vários
   forks somam memória e CPU, e `RLIMIT_NPROC` não serve porque conta os processos do
   usuário inteiro, `servico` incluído.
3. **Recurso por usuário.** Chaveiro do kernel, IPC System V e `/run/user/<uid>` são
   compartilhados por uid. Hoje o filtro nega tudo isso, o que funciona, mas tira do
   comando coisas legítimas.

## Desenho

### Um uid por área

- Cada área ganha um usuário de sistema próprio, sem login e sem shell:
  `shr-<id curto da área>`, com uid numa faixa reservada (ex.: 61000-61999) e grupo
  próprio.
- A pasta da área continua sendo do dono atual. O usuário da área entra por ACL ou grupo:
  leitura sempre, e escrita só quando a área e o papel deixam. Isso replica a regra que
  hoje o Landlock aplica.
- Quem cria e apaga esse usuário é o **ajudante** (o processo privilegiado que já existe).
  Ele ganha uma operação nova e estreita: `usuario_area_garantir(area_id)` e
  `usuario_area_remover(area_id)`, com a faixa de uid fixa na configuração do ajudante.
  O `servico` só pede, nunca escolhe o uid.

### Troca de usuário no lançamento

- O `servico` não tem privilégio para `setuid`. Quem lança passa a ser o ajudante: o
  `servico` manda o pedido do executor (o mesmo `PedidoConfinado` de hoje) por um soquete
  já autenticado. O ajudante faz `fork`, `setgroups([])`, `setgid` e `setuid` para o uid
  da área, e só então executa `servico shell-rapido-worker` com os mesmos argumentos.
- Dentro do executor nada muda: Landlock, seccomp, `close_range`, rlimits e a sonda de
  capacidade continuam iguais. O uid próprio é uma camada a mais, não uma troca.
- O `servico` recebe os pipes do filho pelo soquete (`SCM_RIGHTS`) e continua dono da
  saída, do prazo e do encerramento.

### O que cada item passa a ter

| Furo | Hoje | Com uid por área |
|---|---|---|
| Sinal a pid `>= P` de fora | só o filtro grosseiro | o kernel nega sinal para outro uid (sem `CAP_KILL`) |
| `prlimit64`/`ptrace` no `servico` | filtro e Landlock | o kernel nega para outro uid |
| Teto pela árvore | por processo | `RLIMIT_NPROC` por uid passa a valer (o uid é só da área); com cgroup v2 delegado, `memory.max` e `pids.max` por área |
| Chaveiro, IPC SysV | negados | podem ser liberados: ficam isolados por uid |

### Cgroup (opcional, depois do uid)

Se o host delegar uma subárvore cgroup v2 ao ajudante, cada área ganha
`.../shell-rapido/<area>/` com `memory.max`, `pids.max` e `cpu.max`. O ajudante põe o
filho no cgroup antes do `execve`. Sem delegação, o uid por área já resolve sinal e
`RLIMIT_NPROC`.

## O que não muda

- Comando externo continua sem rede.
- Raiz continua sendo só a área da conversa, com a checagem de acesso.
- Padrão continua fechado: sem o ajudante com a operação nova, o comando externo fica
  como está hoje (só com o confinamento atual), e quem liga continua sendo a configuração.

## Pré-requisitos e riscos

- O ajudante precisa de `CAP_SETUID`/`CAP_SETGID` (já roda privilegiado) e da faixa de uid
  reservada no host. Nada disso vale no contêiner sem mudança no host: se o host não der a
  faixa, a funcionalidade fica desligada.
- O Landlock ABI v6 (kernel 6.12+) fecha o sinal pelo escopo, sem uid novo. Se o host
  subir de kernel antes, o item 1 já fica fechado e o uid por área continua valendo pelos
  itens 2 e 3.
