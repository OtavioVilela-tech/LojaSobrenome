# Publicar no Cloudflare Workers

Este app usa um Worker para a API e um Durable Object com SQLite persistente para guardar usuários, sessões, produtos e movimentações. Os arquivos da interface são publicados como assets estáticos pelo mesmo Worker.

## Publicar

1. Instale o Node.js 22.13 ou mais novo.
2. No diretório do projeto, rode `npm install`.
3. Rode `npx wrangler login` e autorize o Wrangler na sua conta Cloudflare.
4. Crie um código de instalação aleatório, longo e exclusivo. No PowerShell: `$setupCode = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))`.
5. Grave o código como segredo: `npx wrangler secret put SETUP_TOKEN` e cole o valor quando solicitado. Não o coloque no código, em variáveis `vars` ou no GitHub.
6. Publique com `npm run deploy:cloudflare`.
7. Abra o endereço `workers.dev` exibido pelo Wrangler e crie o primeiro usuário informando o código de instalação.

O backup do Worker é um arquivo JSON com produtos e histórico; ele não inclui usuários, hashes de senha ou sessões. A instalação local continua usando SQLite e cria backups `.db`.

## Desenvolvimento local

Rode `npm run dev:cloudflare`. O Wrangler usará o armazenamento SQLite local para o Durable Object. Para testar o cadastro inicial, defina o segredo localmente com `npx wrangler secret put SETUP_TOKEN` ou crie `.dev.vars` (não envie esse arquivo ao GitHub).

O Worker usa PBKDF2 com SHA-256 para senhas novas. O banco Durable Object começa vazio, então o usuário administrativo deve ser criado novamente no primeiro acesso.
