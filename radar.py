import json
import os
import smtplib
from email.message import EmailMessage
import requests
from google import genai

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587


def obtener_cisa_kev(limite: int = 25) -> list[dict]:
    resp = requests.get(CISA_KEV_URL, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    vulns = data.get("vulnerabilities", [])[:limite]
    return [
        {
            "cve": v.get("cveID"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"),
            "action": v.get("requiredAction"),
        }
        for v in vulns
    ]


def generar_resumen_gemini(items: list[dict]) -> str:
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    prompt = f"""
Resume en español, en texto plano claro para correo, las vulnerabilidades más relevantes
para administradores IT (Windows Server, Windows 11, Linux, Cisco, Fortinet,
Google Workspace, GCP, AWS).
Indica: CVE, producto, acción/parche requerida y dónde verificarlo (portal/aviso oficial).
No inventes números KB ni enlaces que no estén respaldados.

Datos:
{json.dumps(items, ensure_ascii=False)}
"""
    resp = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
    )
    return resp.text or "Sin novedades en el lote consultado."


def enviar_correo_gmail(asunto: str, cuerpo: str) -> None:
    remitente = os.environ["SMTP_USER"]
    destino = os.environ.get("EMAIL_TO") or remitente
    clave = os.environ["SMTP_PASS"]

    msg = EmailMessage()
    msg["From"] = remitente
    msg["To"] = destino
    msg["Subject"] = asunto
    msg.set_content(cuerpo)

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(remitente, clave)
        smtp.send_message(msg)


def main() -> None:
    items = obtener_cisa_kev(limite=25)
    resumen = generar_resumen_gemini(items)
    enviar_correo_gmail("[Radar CVE] Resumen de vulnerabilidades", resumen)


if __name__ == "__main__":
    main()
