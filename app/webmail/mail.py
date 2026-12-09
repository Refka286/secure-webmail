"""Fonctionnalités Webmail : boîte de réception, lecture, envoi, envoyés, recherche, suppression."""

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import models, observability
from .auth import login_required

bp = Blueprint("mail", __name__)

MAX_SUBJECT = 200
MAX_BODY = 10_000
MAX_SEARCH = 100


@bp.route("/")
@login_required
def index():
    return redirect(url_for("mail.inbox"))


@bp.route("/inbox")
@login_required
def inbox():
    return render_template("list.html", title="Boîte de réception", mode="inbox",
                           emails=models.inbox(g.user["id"]))


@bp.route("/sent")
@login_required
def sent():
    return render_template("list.html", title="Éléments envoyés", mode="sent",
                           emails=models.sent(g.user["id"]))


@bp.route("/search")
@login_required
def search():
    term = request.args.get("q", "").strip()[:MAX_SEARCH]
    emails = models.search_emails(g.user["id"], term) if term else []
    return render_template("list.html", title="Recherche", mode="search",
                           emails=emails, query=term)


@bp.route("/mail/<int:email_id>")
@login_required
def view(email_id):
    email = models.get_email_for_user(email_id, g.user["id"])
    if email is None:
        # 404 (et non 403) : on ne révèle pas l'existence d'un mail appartenant à un autre.
        abort(404)
    if email["recipient_id"] == g.user["id"] and not email["is_read"]:
        models.mark_read(email_id, g.user["id"])
    return render_template("view.html", email=email)


@bp.route("/compose", methods=["GET", "POST"])
@login_required
def compose():
    recipients = models.list_other_users(g.user["id"])
    if request.method == "POST":
        recipient = request.form.get("recipient", "")
        subject = request.form.get("subject", "").strip()
        body = request.form.get("body", "").strip()
        valid_ids = {str(u["id"]): u["id"] for u in recipients}

        errors = []
        if recipient not in valid_ids:
            errors.append("Destinataire inconnu.")
        if not subject or len(subject) > MAX_SUBJECT:
            errors.append(f"Le sujet est obligatoire ({MAX_SUBJECT} caractères max).")
        if not body or len(body) > MAX_BODY:
            errors.append(f"Le message est obligatoire ({MAX_BODY} caractères max).")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("compose.html", recipients=recipients,
                                   form=request.form), 400

        models.send_email(g.user["id"], valid_ids[recipient], subject, body)
        observability.record_email_sent()
        flash("Message envoyé.", "info")
        return redirect(url_for("mail.sent"))

    return render_template("compose.html", recipients=recipients, form={})


@bp.route("/mail/<int:email_id>/delete", methods=["POST"])
@login_required
def delete(email_id):
    if not models.delete_email_for_user(email_id, g.user["id"]):
        abort(404)
    flash("Message supprimé.", "info")
    return redirect(url_for("mail.inbox"))
