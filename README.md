# Guardião

Aplicação Flask para cadastro, login e recuperação de senha, pronta para
desenvolvimento local e deploy serverless na Vercel.

## Estrutura

```text
sistema_de_login/
├── data/                 # Banco SQLite usado apenas localmente
├── login_app/            # Backend, páginas HTML e arquivos estáticos
│   └── templates/
├── public/assets/        # CSS, JavaScript e favicon
├── tests/                # Testes de integração
├── main.py               # Entrada da aplicação
├── requirements.txt      # Dependências Python
├── vercel.json           # Configuração do deploy
└── README.md
```

## Executar

No PowerShell, dentro desta pasta:

```powershell
.\.venv\Scripts\python.exe main.py
```

Abra `http://127.0.0.1:5000` no navegador.

O ambiente virtual e o Flask já estão instalados. Para recriar o ambiente em
outro computador, instale Python 3.10 ou superior e execute:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

O banco `data/usuarios.db` é criado automaticamente. A chave de sessão local
fica em `instance/secret_key`; ambos estão ignorados pelo Git.

## Testar

```powershell
.\.venv\Scripts\python.exe -m unittest -v tests\test_web.py
```

Em produção, defina `LOGIN_SECRET_KEY`, habilite `SESSION_COOKIE_SECURE=1`, use
HTTPS e execute a aplicação por um servidor WSGI apropriado.

## Deploy na Vercel

O deploy usa PostgreSQL porque o sistema de arquivos das funções serverless não
é persistente. A configuração recomendada é:

1. Importe este repositório na Vercel.
2. Em **Storage**, adicione a integração **Neon Postgres** ao projeto. Ela cria
   e preenche `DATABASE_URL` automaticamente.
3. Em **Settings > Environment Variables**, crie `LOGIN_SECRET_KEY` com uma
   chave aleatória longa para Production, Preview e Development.
4. Faça um novo deploy.

A tabela `users` e seus índices são criados automaticamente na primeira
inicialização. Não coloque a URL do banco nem a chave secreta no GitHub.
