import sqlite3
from pathlib import Path

DB_PATH = Path("instance/grupo_igreja.db")


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def garantir_tabela_password_resets(conn: sqlite3.Connection | None = None) -> None:
    sql = """
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            created_by_admin_id INTEGER NULL,
            FOREIGN KEY (user_id) REFERENCES usuarios(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_password_resets_user
        ON password_resets(user_id);
    """
    if conn is not None:
        conn.executescript(sql)
        return

    with get_connection() as local_conn:
        local_conn.executescript(sql)


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                nickname TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                perfil TEXT NOT NULL DEFAULT 'membro',
                status TEXT NOT NULL DEFAULT 'pendente',
                criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS eventos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titulo TEXT NOT NULL,
                data_evento TEXT NOT NULL,
                descricao TEXT
            );

            CREATE TABLE IF NOT EXISTS presencas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                evento_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'presente',
                registrado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(usuario_id, evento_id),
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE,
                FOREIGN KEY (evento_id) REFERENCES eventos (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS justificativas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                evento_id INTEGER NOT NULL,
                motivo TEXT NOT NULL,
                status_analise TEXT NOT NULL DEFAULT 'pendente',
                criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE,
                FOREIGN KEY (evento_id) REFERENCES eventos (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS escalas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evento_id INTEGER NOT NULL,
                usuario_id INTEGER NOT NULL,
                atividade TEXT NOT NULL,
                concluida INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (evento_id) REFERENCES eventos (id) ON DELETE CASCADE,
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
            );
            """
        )
        garantir_tabela_password_resets(conn)