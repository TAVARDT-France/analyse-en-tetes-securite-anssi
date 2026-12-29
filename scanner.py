#!/usr/bin/env python3
import json
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

MIN_HSTS_AGE = 15552000
TOOL_URL = "https://tools.tavardt.com/fr/analyse-en-tetes-securite/"
PORTAL_URL = "https://ag.tavardt.com/fr/"

STR = {
    "usage": "Utilisation : python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT : Auditeur HTTP Sécurité & {norm_short}",
    "target": "Cible",
    "score": "Score",
    "grade": "Note",
    "status": "Statut",
    "ok": "CONFORME (>= 80)",
    "fail": "ATTENTION : RISQUE PÉRIMÉTRIQUE (< 80)",
    "web_lbl": "Vérification complète en ligne",
    "support_lbl": "Support entreprise et cyberdéfense",
    "md_title": "Audit HTTP Sécurité & {norm_short}",
    "col_check": "Contrôle",
    "col_status": "Statut",
    "col_pts": "Points",
    "col_detail": "Détail",
    "gen_by": "Généré par",
    "err_net": "Erreur lors de l'inspection : {err}",
    "h_hsts": "Strict-Transport-Security (HSTS)",
    "h_hsts_ok": "HSTS actif avec max-age conforme ({val}).",
    "h_hsts_weak": "HSTS présent mais max-age inférieur à {min_age}s ({val}).",
    "h_hsts_fail": "Absent : impose HTTPS et bloque les attaques par rétrogradation SSL/TLS.",
    "h_csp": "Content-Security-Policy (CSP)",
    "h_csp_ok": "CSP configurée dans la réponse HTTP.",
    "h_csp_fail": "Absent : atténue les failles XSS et restreint les sources de scripts.",
    "h_xfo": "Protection Anti-Clickjacking (X-Frame-Options / frame-ancestors)",
    "h_xfo_ok": "Protection contre le détournement de clic active.",
    "h_xfo_fail": "Absent : empêche l’intégration non autorisée en iframe.",
    "h_xcto": "X-Content-Type-Options (nosniff)",
    "h_xcto_ok": "Directive nosniff active contre le MIME-sniffing.",
    "h_xcto_fail": "Absent ou invalide : empêche le MIME-sniffing.",
    "h_ref": "Referrer-Policy",
    "h_ref_ok": "Referrer-Policy configurée ({val}).",
    "h_ref_fail": "Absent : évite la fuite de paramètres sensibles dans les URL.",
    "h_perm": "Permissions-Policy",
    "h_perm_ok": "Permissions-Policy restreint les API sensibles du navigateur.",
    "h_perm_fail": "Absent : applique le moindre privilège sur caméra, micro et géolocalisation.",
    "h_leak": "Masquage de Version Serveur (Server / X-Powered-By)",
    "h_leak_ok": "Aucune version détaillée de serveur ou moteur exposée.",
    "h_leak_fail": "Bannière technique détaillée exposée ({val}).",
    "act_target": "URL de production ou staging à auditer",
    "act_strict": "Faire échouer le workflow si le score est inférieur à 80",
    "act_fmt": "Format de sortie : scorecard, markdown ou json",
    "act_rep": "Rapport généré par l'audit",
    "r_h1": "Auditeur d’En-têtes HTTP & {norm_short}",
    "r_s1": "1. Périmètre Technique et Réglementaire",
    "r_s2": "2. Démarrage Rapide (CLI Sans Dépendance)",
    "r_s3": "3. Automatisation GitHub Actions (CI/CD)",
    "r_s4": "4. Tests Automatisés",
    "r_s5": "5. Foire Aux Questions (FAQ Juridique & Technique)",
    "r_links": "Liens Utiles",
    "r_l_tool": "Analyseur Web Gratuit",
    "r_l_portal": "Portail Entreprise",
    "r_l_contact": "Contact Technique",
    "r_lic": "Licence",
    "r_lic_p": "Distribué sous licence MIT. Voir [LICENSE](LICENSE).",
    "badge_lbl": "Diagnostic Web",
    "badge_url": "Diagnostic%20Web"
}


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def audit_headers(raw_headers, url="target"):
    norm = {k.lower(): v for k, v in (raw_headers or {}).items()}
    checks = []
    score = 0

    hsts = norm.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age >= MIN_HSTS_AGE:
            score += 20
            checks.append({
                "id": "hsts",
                "label": STR["h_hsts"],
                "passed": True,
                "points": 20,
                "detail": STR["h_hsts_ok"].format(val=hsts),
            })
        else:
            score += 10
            checks.append({
                "id": "hsts",
                "label": STR["h_hsts"],
                "passed": False,
                "points": 10,
                "detail": STR["h_hsts_weak"].format(min_age=MIN_HSTS_AGE, val=hsts),
            })
    else:
        checks.append({
            "id": "hsts",
            "label": STR["h_hsts"],
            "passed": False,
            "points": 0,
            "detail": STR["h_hsts_fail"],
        })

    csp = norm.get("content-security-policy", "")
    if csp.strip():
        score += 25
        checks.append({
            "id": "csp",
            "label": STR["h_csp"],
            "passed": True,
            "points": 25,
            "detail": STR["h_csp_ok"],
        })
    else:
        checks.append({
            "id": "csp",
            "label": STR["h_csp"],
            "passed": False,
            "points": 0,
            "detail": STR["h_csp_fail"],
        })

    xfo = norm.get("x-frame-options", "")
    has_frame_ancestors = bool(re.search(r"frame-ancestors\s+[^;]+", csp, re.I))
    if xfo.strip() or has_frame_ancestors:
        score += 15
        checks.append({
            "id": "clickjacking",
            "label": STR["h_xfo"],
            "passed": True,
            "points": 15,
            "detail": STR["h_xfo_ok"],
        })
    else:
        checks.append({
            "id": "clickjacking",
            "label": STR["h_xfo"],
            "passed": False,
            "points": 0,
            "detail": STR["h_xfo_fail"],
        })

    xcto = norm.get("x-content-type-options", "")
    if xcto.strip().lower() == "nosniff":
        score += 15
        checks.append({
            "id": "xcto",
            "label": STR["h_xcto"],
            "passed": True,
            "points": 15,
            "detail": STR["h_xcto_ok"],
        })
    else:
        checks.append({
            "id": "xcto",
            "label": STR["h_xcto"],
            "passed": False,
            "points": 0,
            "detail": STR["h_xcto_fail"],
        })

    ref = norm.get("referrer-policy", "")
    if ref.strip():
        score += 10
        checks.append({
            "id": "referrer_policy",
            "label": STR["h_ref"],
            "passed": True,
            "points": 10,
            "detail": STR["h_ref_ok"].format(val=ref),
        })
    else:
        checks.append({
            "id": "referrer_policy",
            "label": STR["h_ref"],
            "passed": False,
            "points": 0,
            "detail": STR["h_ref_fail"],
        })

    perm = norm.get("permissions-policy", "")
    if perm.strip():
        score += 10
        checks.append({
            "id": "permissions_policy",
            "label": STR["h_perm"],
            "passed": True,
            "points": 10,
            "detail": STR["h_perm_ok"],
        })
    else:
        checks.append({
            "id": "permissions_policy",
            "label": STR["h_perm"],
            "passed": False,
            "points": 0,
            "detail": STR["h_perm_fail"],
        })

    leaks = []
    server_hdr = norm.get("server", "")
    powered_hdr = norm.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", server_hdr):
        leaks.append(f"Server: {server_hdr}")
    if powered_hdr.strip():
        leaks.append(f"X-Powered-By: {powered_hdr}")

    if not leaks:
        score += 5
        checks.append({
            "id": "banner_minimization",
            "label": STR["h_leak"],
            "passed": True,
            "points": 5,
            "detail": STR["h_leak_ok"],
        })
    else:
        checks.append({
            "id": "banner_minimization",
            "label": STR["h_leak"],
            "passed": False,
            "points": 0,
            "detail": STR["h_leak_fail"].format(val="; ".join(leaks)),
        })

    return {
        "url": url,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": score >= 80,
        "checks": checks,
    }


def scan_url(target_url, timeout=12):
    url = target_url.strip()
    if not urlparse(url).scheme:
        url = "https://" + url
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TAVARDT-Security-Scanner/3.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        headers = dict(response.headers.items())
        return audit_headers(headers, response.geturl() or url)


def format_markdown(report):
    status = STR["ok"] if report["compliant"] else STR["fail"]
    lines = [
        f"### Audit HTTP Sécurité & ANSSI RGS & RGPD Art. 32: {report['url']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{status}`",
        "",
        f"| {STR['col_check']} | {STR['col_status']} | {STR['col_pts']} | {STR['col_detail']} |",
        "| :--- | :---: | :---: | :--- |",
    ]
    for c in report["checks"]:
        lines.append(f"| {c['label']} | {'OK' if c['passed'] else 'FAIL'} | {c['points']} | {c['detail']} |")
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-France/analyse-en-tetes-securite-anssi` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("==============================================================")
    print("  TAVARDT : Auditeur HTTP Sécurité & ANSSI RGS & RGPD Art. 32")
    print("==============================================================")
    print(f"  {STR['target']}: {report['url']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {STR['ok'] if report['compliant'] else STR['fail']}")
    print("--------------------------------------------------------------")
    for c in report["checks"]:
        badge = "[OK]  " if c["passed"] else "[FAIL]"
        print(f"  {badge} {c['label']} (+{c['points']} pts)")
        print(f"         {c['detail']}")
    print("--------------------------------------------------------------")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("==============================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    use_json = "--json" in args
    use_md = "--markdown" in args
    strict = "--strict" in args

    try:
        report = scan_url(target)
    except Exception as exc:
        print(STR["err_net"].format(err=exc), file=sys.stderr)
        sys.exit(1)

    if use_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif use_md:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if strict and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
