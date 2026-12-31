import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from database import garantir_tabela_password_resets, get_connection, init_db

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")

init_db()
garantir_tabela_password_resets()


def get_tab_id():
    return (
        request.args.get("tab")
        or request.form.get("tab")
        or request.headers.get("X-Tab-Id")
        or "default"
    )


def redirect_tab(endpoint, **kwargs):
    kwargs.setdefault("tab", getattr(g, "tab_id", "default"))
    return redirect(url_for(endpoint, **kwargs))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.usuario is None:
            flash("Faça login para acessar esta área.", "warning")
            return redirect_tab("login")
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.usuario is None:
            return redirect_tab("login")
        if g.usuario["perfil"] != "admin":
            flash("Acesso restrito ao administrador.", "error")
            return redirect_tab("painel")
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_tab_id():
    return {"tab_id": getattr(g, "tab_id", "default")}


@app.before_request
def carregar_usuario():
    g.tab_id = get_tab_id()
    g.usuario = None
    sessoes = session.get("sessoes_abas") or {}
    usuario_id = sessoes.get(g.tab_id)
    if usuario_id:
        with get_connection() as conn:
            g.usuario = conn.execute(
                "SELECT id, nome, nickname, perfil, status, oculto_ate_data FROM usuarios WHERE id = ?",
                (usuario_id,),
            ).fetchone()


@app.route("/health")
def health():
    return {"status": "ok", "banco": "conectado"}


@app.route("/")
def index():
    if g.usuario:
        return redirect_tab("painel")
    return redirect_tab("login")


@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        nickname = request.form.get("nickname", "").strip().lower()
        senha = request.form.get("senha", "")

        if not nome or not nickname or not senha:
            flash("Preencha nome, nickname e senha.", "error")
            return render_template("cadastro.html")

        senha_hash = generate_password_hash(senha)
        try:
            with get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO usuarios (nome, nickname, senha_hash, perfil, status)
                    VALUES (?, ?, ?, 'membro', 'pendente')
                    """,
                    (nome, nickname, senha_hash),
                )
        except Exception:
            flash("Esse nickname já está em uso.", "error")
            return render_template("cadastro.html")

        flash("Cadastro enviado! Aguarde aprovação do administrador.", "info")
        return redirect_tab("login")

    return render_template("cadastro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        nickname = request.form.get("nickname", "").strip().lower()
        senha = request.form.get("senha", "")

        with get_connection() as conn:
            usuario = conn.execute(
                "SELECT id, nome, nickname, senha_hash, perfil, status FROM usuarios WHERE nickname = ?",
                (nickname,),
            ).fetchone()

        if not usuario or not check_password_hash(usuario["senha_hash"], senha):
            flash("Usuário ou senha inválidos.", "error")
            return render_template("login.html", usuario=g.usuario)

        if usuario["status"] == "pendente":
            flash("Seu cadastro está pendente. Aguarde a aprovação do administrador.", "warning")
            return render_template("login.html", usuario=g.usuario)

        if usuario["status"] != "aprovado":
            flash(f"Seu cadastro está '{usuario['status']}'. Fale com o administrador.", "error")
            return render_template("login.html", usuario=g.usuario)

        tab_id = g.tab_id if g.tab_id != "default" else uuid.uuid4().hex[:12]
        sessoes = dict(session.get("sessoes_abas") or {})
        sessoes[tab_id] = usuario["id"]
        session["sessoes_abas"] = sessoes
        session.modified = True
        g.tab_id = tab_id

        flash("Login realizado com sucesso.", "success")
        return redirect_tab("painel", tab=tab_id)

    return render_template("login.html", usuario=g.usuario)


@app.route("/logout")
def logout():
    sessoes = dict(session.get("sessoes_abas") or {})
    sessoes.pop(g.tab_id, None)
    session["sessoes_abas"] = sessoes
    session.modified = True
    flash("Sessão desta aba encerrada.", "success")
    return redirect_tab("login")


@app.route("/painel")
@login_required
def painel():
    with get_connection() as conn:
        escalas_todas = conn.execute(
            """
            SELECT e.id, e.evento_id, e.usuario_id, e.atividade, e.concluida,
                   e.confirmacao, e.justificativa, e.status_justificativa,
                   ev.titulo, ev.data_evento, u.nome, u.nickname
            FROM escalas e
            JOIN eventos ev ON ev.id = e.evento_id
            JOIN usuarios u ON u.id = e.usuario_id
            ORDER BY ev.data_evento DESC, e.id DESC
            """
        ).fetchall()

        resets_pendentes = 0
        if g.usuario["perfil"] == "admin":
            agora_iso = datetime.now(timezone.utc).isoformat()
            resets_pendentes = conn.execute(
                "SELECT COUNT(*) FROM password_resets WHERE used = 0 AND expires_at > ?",
                (agora_iso,),
            ).fetchone()[0]

    minhas_escalas = [e for e in escalas_todas if e["usuario_id"] == g.usuario["id"]]
    eventos_confirmados = {e["evento_id"] for e in minhas_escalas if e["confirmacao"] == "sim"}
    escala_completa_membro = [e for e in escalas_todas if e["evento_id"] in eventos_confirmados]
    corte = g.usuario["oculto_ate_data"]
    pendencias_admin = [
        e for e in escalas_todas
        if e["confirmacao"] == "nao"
        and e["status_justificativa"] == "pendente"
        and (not corte or e["data_evento"] > corte)
    ]

    return render_template(
        "painel.html",
        usuario=g.usuario,
        minhas_escalas=minhas_escalas,
        escala_completa_membro=escala_completa_membro,
        pendencias_admin=pendencias_admin,
        resets_pendentes=resets_pendentes,
    )


@app.route("/admin/usuarios", methods=["GET", "POST"])
@login_required
@admin_required
def admin_usuarios():
    filtro_status = request.args.get("status", "todos").strip().lower()
    if filtro_status not in ("todos", "pendente", "aprovado", "bloqueado"):
        filtro_status = "todos"

    with get_connection() as conn:
        if request.method == "POST":
            acao = request.form.get("acao")
            if acao == "limpar_resets":
                resumo = _limpar_tokens_expirados(conn)
                flash(
                    f"Higiene concluída: {resumo['marcados_expirados']} expirado(s) encerrado(s), "
                    f"{resumo['removidos_antigos']} antigo(s) removido(s).",
                    "info",
                )
                return redirect_tab("admin_usuarios", status=filtro_status)

            usuario_id = request.form.get("usuario_id", type=int)
            perfil = request.form.get("perfil", "membro")
            if perfil not in ("membro", "admin"):
                perfil = "membro"

            if usuario_id and acao == "aprovar":
                conn.execute(
                    "UPDATE usuarios SET status = 'aprovado', perfil = ? WHERE id = ?",
                    (perfil, usuario_id),
                )
                flash("Usuário aprovado.", "success")
            elif usuario_id and acao == "bloquear":
                conn.execute(
                    "UPDATE usuarios SET status = 'bloqueado' WHERE id = ?",
                    (usuario_id,),
                )
                flash("Usuário bloqueado.", "warning")
            elif usuario_id and acao == "revisar_pendente":
                conn.execute(
                    "UPDATE usuarios SET status = 'pendente' WHERE id = ?",
                    (usuario_id,),
                )
                flash("Usuário marcado como pendente para revisão/renovação.", "info")
            return redirect_tab("admin_usuarios", status=filtro_status)

        sql = """
            SELECT id, nome, nickname, perfil, status, criado_em
            FROM usuarios
        """
        params = []
        if filtro_status != "todos":
            sql += " WHERE status = ?"
            params.append(filtro_status)
        sql += " ORDER BY id DESC"
        usuarios = conn.execute(sql, params).fetchall()

        agora_iso = datetime.now(timezone.utc).isoformat()
        resets_ativos_total = conn.execute(
            "SELECT COUNT(*) FROM password_resets WHERE used = 0 AND expires_at > ?",
            (agora_iso,),
        ).fetchone()[0]

    return render_template(
        "admin_usuarios.html",
        usuario=g.usuario,
        usuarios=usuarios,
        filtro_status=filtro_status,
        resets_ativos_total=resets_ativos_total,
    )


@app.route("/eventos", methods=["GET", "POST"])
@login_required
def eventos():
    with get_connection() as conn:
        if request.method == "POST" and g.usuario["perfil"] == "admin":
            titulo = request.form.get("titulo", "").strip()
            data_evento = request.form.get("data_evento", "").strip()
            descricao = request.form.get("descricao", "").strip()
            if titulo and data_evento:
                conn.execute(
                    "INSERT INTO eventos (titulo, data_evento, descricao) VALUES (?, ?, ?)",
                    (titulo, data_evento, descricao),
                )
                flash("Evento cadastrado.", "success")
            return redirect_tab("eventos")

        lista_eventos = conn.execute(
            "SELECT id, titulo, data_evento, descricao FROM eventos ORDER BY data_evento DESC"
        ).fetchall()
        membros = conn.execute(
            "SELECT id, nome, nickname FROM usuarios WHERE status = 'aprovado' ORDER BY nome"
        ).fetchall()

        busca_evento = request.args.get("evento_busca", "").strip()
        mostrar_todas = request.args.get("todas") == "1"
        corte_data = request.args.get("data_ate", "").strip()
        if not mostrar_todas and not corte_data and g.usuario["perfil"] == "admin":
            corte_data = g.usuario["oculto_ate_data"] or ""

        sql = """
            SELECT e.id, e.evento_id, e.atividade, e.concluida,
                   e.confirmacao, e.justificativa, e.status_justificativa,
                   ev.titulo, ev.data_evento, u.nome, u.nickname
            FROM escalas e
            JOIN eventos ev ON ev.id = e.evento_id
            JOIN usuarios u ON u.id = e.usuario_id
            WHERE 1=1
        """
        params = []

        if busca_evento:
            sql += " AND (ev.data_evento || ' - ' || ev.titulo LIKE ? OR ev.titulo LIKE ? OR ev.data_evento LIKE ?)"
            termo = f"%{busca_evento}%"
            params.extend([termo, termo, termo])
        elif corte_data and not mostrar_todas:
            sql += " AND ev.data_evento > ?"
            params.append(corte_data)

        sql += " ORDER BY ev.data_evento DESC, e.id DESC"
        escalas = conn.execute(sql, params).fetchall()

        if not busca_evento and not mostrar_todas and escalas:
            evento_foco = escalas[0]["evento_id"]
            escalas = [e for e in escalas if e["evento_id"] == evento_foco]

    return render_template(
        "eventos.html",
        usuario=g.usuario,
        eventos=lista_eventos,
        membros=membros,
        escalas=escalas,
        busca_evento=busca_evento,
        corte_data=corte_data,
        mostrar_todas=mostrar_todas,
    )


@app.route("/escalas", methods=["POST"])
@login_required
@admin_required
def criar_escala():
    evento_id = request.form.get("evento_id", type=int)
    usuario_id = request.form.get("usuario_id", type=int)
    atividade = request.form.get("atividade", "").strip()

    if not (evento_id and usuario_id and atividade):
        flash("Preencha evento, membro e função.", "warning")
        return redirect_tab("eventos")

    with get_connection() as conn:
        funcao_existe = conn.execute(
            """
            SELECT id FROM escalas
            WHERE evento_id = ? AND LOWER(TRIM(atividade)) = LOWER(?)
            """,
            (evento_id, atividade),
        ).fetchone()
        if funcao_existe:
            flash("Função já definida!", "warning")
            return redirect_tab("eventos")

        membro_existe = conn.execute(
            """
            SELECT id FROM escalas
            WHERE evento_id = ? AND usuario_id = ?
            """,
            (evento_id, usuario_id),
        ).fetchone()
        if membro_existe:
            flash("Esse membro já foi selecionado para uma função", "warning")
            return redirect_tab("eventos")

        conn.execute(
            "INSERT INTO escalas (evento_id, usuario_id, atividade) VALUES (?, ?, ?)",
            (evento_id, usuario_id, atividade),
        )

    flash("Escala atribuída.", "success")
    return redirect_tab("eventos")


@app.route("/escalas/<int:escala_id>/responder", methods=["POST"])
@login_required
def responder_escala(escala_id):
    resposta = request.form.get("resposta")
    justificativa = request.form.get("justificativa", "").strip()[:200]

    with get_connection() as conn:
        escala = conn.execute(
            "SELECT id, usuario_id, confirmacao FROM escalas WHERE id = ?", (escala_id,)
        ).fetchone()
        if not escala or escala["usuario_id"] != g.usuario["id"]:
            flash("Escala não encontrada para o seu usuário.", "error")
            return redirect_tab("painel")

        if escala["confirmacao"] != "pendente":
            flash("Esta escala já foi respondida e não pode ser alterada.", "warning")
            return redirect_tab("painel")

        if resposta == "sim":
            conn.execute(
                """
                UPDATE escalas
                SET confirmacao = 'sim', justificativa = NULL, status_justificativa = 'nenhuma'
                WHERE id = ?
                """,
                (escala_id,),
            )
            flash("Escala confirmada! A escala completa foi liberada no seu painel.", "success")
        elif resposta == "nao":
            if not justificativa:
                flash("Digite uma justificativa de até 200 caracteres.", "warning")
                return redirect_tab("painel")
            conn.execute(
                """
                UPDATE escalas
                SET confirmacao = 'nao', justificativa = ?, status_justificativa = 'pendente'
                WHERE id = ?
                """,
                (justificativa, escala_id),
            )
            flash("Justificativa enviada.", "warning")
        else:
            flash("Resposta inválida.", "error")

    return redirect_tab("painel")


@app.route("/admin/escalas/<int:escala_id>/justificativa", methods=["POST"])
@login_required
@admin_required
def decidir_justificativa(escala_id):
    decisao = request.form.get("decisao")
    if decisao not in ("aprovada", "recusada"):
        flash("Decisão inválida.", "error")
        return redirect_tab("painel")

    with get_connection() as conn:
        conn.execute(
            "UPDATE escalas SET status_justificativa = ? WHERE id = ?",
            (decisao, escala_id),
        )

    flash(f"Justificativa marcada como {decisao}.", "success")
    return redirect_tab("painel")


@app.route("/admin/escalas/<int:escala_id>/remover", methods=["POST"])
@login_required
@admin_required
def remover_escala(escala_id):
    destino = request.form.get("destino", "eventos")
    rota_retorno = "painel" if destino == "painel" else "eventos"

    with get_connection() as conn:
        conn.execute("DELETE FROM escalas WHERE id = ?", (escala_id,))

    flash("Escala revertida. Agora você pode atribuir outra pessoa.", "warning")
    return redirect_tab(rota_retorno)


@app.route("/admin/escalas/ocultar-ate", methods=["POST"])
@login_required
@admin_required
def ocultar_escalas_ate():
    data_corte = request.form.get("data_corte", "").strip()
    destino = request.form.get("destino", "painel")
    rota_retorno = "eventos" if destino == "eventos" else "painel"

    with get_connection() as conn:
        conn.execute(
            "UPDATE usuarios SET oculto_ate_data = ? WHERE id = ?",
            (data_corte or None, g.usuario["id"]),
        )

    if data_corte:
        flash(f"Escalas e confirmações até {data_corte} ocultadas da tela ativa (mantidas no banco).", "success")
    else:
        flash("Filtro de data removido: exibindo todas as datas.", "success")
    return redirect_tab(rota_retorno)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _gerar_token_reset(conn, user_id: int, admin_id: int | None = None) -> str:
    conn.execute(
        "UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0",
        (user_id,),
    )
    token_puro = secrets.token_urlsafe(32)
    token_hash = _hash_token(token_puro)
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()

    conn.execute(
        """
        INSERT INTO password_resets (user_id, token_hash, expires_at, used, created_by_admin_id)
        VALUES (?, ?, ?, 0, ?)
        """,
        (user_id, token_hash, expires_at, admin_id),
    )
    return token_puro

def _limpar_tokens_expirados(conn, dias_retencao: int = 30) -> dict[str, int]:
    """
    1) Marca como usados/expirados (used = 1) tokens ainda abertos que já venceram.
    2) Remove registros antigos já consumidos/expirados além da janela de retenção.
    """
    agora_iso = datetime.now(timezone.utc).isoformat()
    limite_iso = (datetime.now(timezone.utc) - timedelta(days=dias_retencao)).isoformat()

    cur_expirados = conn.execute(
        """
        UPDATE password_resets
        SET used = 1
        WHERE used = 0 AND expires_at <= ?
        """,
        (agora_iso,),
    )
    cur_antigos = conn.execute(
        """
        DELETE FROM password_resets
        WHERE used = 1 AND created_at < ?
        """,
        (limite_iso,),
    )
    return {
        "marcados_expirados": cur_expirados.rowcount or 0,
        "removidos_antigos": cur_antigos.rowcount or 0,
    }

@app.route("/esqueci-senha", methods=["GET", "POST"])
def esqueci_senha():
    tab_id = getattr(g, "tab_id", None) or get_tab_id()

    if request.method == "POST":
        identificador = request.form.get("identificador", "").strip().lower()
        if not identificador:
            flash("Informe seu nickname cadastrado.", "warning")
            return redirect_tab("esqueci_senha")

        with get_connection() as conn:
            usuario = conn.execute(
                "SELECT id, nome, nickname FROM usuarios WHERE LOWER(nickname) = ?",
                (identificador,),
            ).fetchone()

            if usuario:
                token = _gerar_token_reset(conn, usuario["id"])
                link_reset = url_for("redefinir_senha", token=token, tab=tab_id, _external=True)
                app.logger.info(f"[RESET SENHA] Usuário: {usuario['nickname']} | Link: {link_reset}")

        flash(
            "Se o nickname estiver cadastrado, geramos um link de recuperação válido por 30 minutos. Caso precise de apoio, peça ao administrador.",
            "info",
        )
        return redirect_tab("login")

    return render_template("esqueci_senha.html", tab_id=tab_id)


@app.route("/redefinir-senha/<token>", methods=["GET", "POST"])
def redefinir_senha(token: str):
    tab_id = getattr(g, "tab_id", None) or get_tab_id()
    token_hash = _hash_token(token)

    with get_connection() as conn:
        registro = conn.execute(
            """
            SELECT pr.id, pr.user_id, pr.expires_at, pr.used, u.nickname, u.nome
            FROM password_resets pr
            JOIN usuarios u ON u.id = pr.user_id
            WHERE pr.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        agora = datetime.now(timezone.utc)
        invalido = (
            not registro
            or registro["used"] == 1
            or datetime.fromisoformat(registro["expires_at"]) < agora
        )

        if invalido:
            flash("Este link de recuperação é inválido ou já expirou.", "error")
            return redirect_tab("esqueci_senha")

        if request.method == "POST":
            nova_senha = request.form.get("nova_senha", "")
            confirmar_senha = request.form.get("confirmar_senha", "")

            if len(nova_senha) < 6:
                flash("A nova senha deve ter pelo menos 6 caracteres.", "warning")
                return redirect(url_for("redefinir_senha", token=token, tab=tab_id))

            if nova_senha != confirmar_senha:
                flash("As senhas não coincidem.", "warning")
                return redirect(url_for("redefinir_senha", token=token, tab=tab_id))

            senha_hash = generate_password_hash(nova_senha)
            conn.execute(
                "UPDATE usuarios SET senha_hash = ? WHERE id = ?",
                (senha_hash, registro["user_id"]),
            )
            conn.execute(
                "UPDATE password_resets SET used = 1 WHERE user_id = ?",
                (registro["user_id"],),
            )

            flash(f"Senha atualizada! Seu login é: {registro['nickname']}", "success")
            return redirect_tab("login")

        return render_template(
            "redefinir_senha.html",
            tab_id=tab_id,
            token=token,
            login_usuario=registro["nickname"],
        )


@app.route("/admin/gerar-reset/<int:user_id>", methods=["POST"])
@login_required
@admin_required
def admin_gerar_reset(user_id: int):
    tab_id = getattr(g, "tab_id", None) or get_tab_id()
    sessoes = session.get("sessoes_abas") or {}
    admin_id = sessoes.get(tab_id) or (g.usuario["id"] if g.usuario else None)

    with get_connection() as conn:
        usuario = conn.execute(
            "SELECT id, nome, nickname FROM usuarios WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not usuario:
            flash("Membro não encontrado.", "error")
            return redirect_tab("admin_recuperacao")

        token = _gerar_token_reset(conn, usuario["id"], admin_id=admin_id)

    link_reset = url_for("redefinir_senha", token=token, tab=tab_id, _external=True)
    flash(
        f"Link temporário (30 min) para {usuario['nome']} ({usuario['nickname']}): {link_reset}",
        "success",
    )
    return redirect_tab("admin_recuperacao")


@app.route("/admin/recuperacao", methods=["GET"])
@login_required
@admin_required
def admin_recuperacao():
    busca = request.args.get("q", "").strip().lower()
    agora_iso = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        sql = """
            SELECT u.id, u.nome, u.nickname, u.perfil, u.status,
                   (
                       SELECT COUNT(*) FROM password_resets pr
                       WHERE pr.user_id = u.id
                         AND pr.used = 0
                         AND pr.expires_at > ?
                   ) AS resets_ativos
            FROM usuarios u
            WHERE 1=1
        """
        params = [agora_iso]
        if busca:
            sql += " AND (LOWER(u.nome) LIKE ? OR LOWER(u.nickname) LIKE ?)"
            termo = f"%{busca}%"
            params.extend([termo, termo])
        sql += " ORDER BY u.nome"
        membros = conn.execute(sql, params).fetchall()

        historico_resets = conn.execute(
            """
            SELECT pr.id, pr.user_id, pr.expires_at, pr.used, pr.created_at,
                   pr.created_by_admin_id,
                   u.nome AS membro_nome, u.nickname AS membro_nickname,
                   adm.nome AS admin_nome, adm.nickname AS admin_nickname
            FROM password_resets pr
            JOIN usuarios u ON u.id = pr.user_id
            LEFT JOIN usuarios adm ON adm.id = pr.created_by_admin_id
            ORDER BY pr.id DESC
            LIMIT 30
            """
        ).fetchall()

    return render_template(
        "admin_recuperacao.html",
        usuario=g.usuario,
        membros=membros,
        historico_resets=historico_resets,
        agora_iso=agora_iso,
        busca=busca,
    )


@app.route("/admin/revogar-reset/<int:reset_id>", methods=["POST"])
@login_required
@admin_required
def admin_revogar_reset(reset_id: int):
    with get_connection() as conn:
        registro = conn.execute(
            """
            SELECT pr.id, pr.used, u.nickname
            FROM password_resets pr
            JOIN usuarios u ON u.id = pr.user_id
            WHERE pr.id = ?
            """,
            (reset_id,),
        ).fetchone()

        if not registro:
            flash("Token de recuperação não encontrado.", "error")
            return redirect_tab("admin_recuperacao")

        if registro["used"] == 1:
            flash("Este token já foi utilizado ou revogado.", "warning")
            return redirect_tab("admin_recuperacao")

        conn.execute(
            "UPDATE password_resets SET used = 1 WHERE id = ?",
            (reset_id,),
        )

    flash(f"Token de @{registro['nickname']} revogado com sucesso.", "success")
    return redirect_tab("admin_recuperacao")


if __name__ == "__main__":
    app.run(debug=True)