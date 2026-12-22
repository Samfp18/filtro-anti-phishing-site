"""Gera a base pública de phishing que a extensão baixa e consulta DENTRO do navegador.

Fonte: Phishing.Database (https://github.com/Phishing-Database/Phishing.Database, licença MIT).
Saída (pasta indicada):
  base.bin    impressões de 6 bytes (FNV-1a de 64 bits dobrado para 48), em ordem crescente
  base.json   data, total e sha256 do arquivo, para a extensão saber se há novidade

Saem da lista: domínios oficiais e serviços conhecidos (exclusoes.txt) e os sites mais
visitados do mundo (lista Tranco), que aparecem ali por abuso de terceiros.

Uso:  python gerar_base.py PASTA_DE_SAIDA [--fontes PASTA_COM_ARQUIVOS_JA_BAIXADOS]
Não precisa instalar nada além do Python.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
PASTA = "phishing-domains-ACTIVE/"
MANIFESTO = "phishing-domains-ACTIVE.manifest.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
TOP = 1_000_000         # sites populares retirados da lista
MINIMO = 100_000        # menos que isso indica fonte quebrada: não publica
MAXIMO = 1_000_000      # limite aceito pela extensão (6 MB)
HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")


def impressao(host: str) -> int:
    """Igual a impressao() em extensao-chrome/lib/base.js."""
    h = 0xCBF29CE484222325
    for b in host.encode("ascii"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return (h ^ (h >> 48)) & 0xFFFFFFFFFFFF


def baixar(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "gerador-base-phishing"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def limpar(linhas, excluidos: set[str], populares: set[str]) -> set[str]:
    fica = set()
    for linha in linhas:
        h = linha.strip().lower().rstrip(".")
        h = h[4:] if h.startswith("www.") else h
        if not HOST_RE.match(h) or h in populares:
            continue
        partes = h.split(".")
        if any(".".join(partes[i:]) in excluidos for i in range(len(partes))):
            continue
        fica.add(h)
    return fica


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("saida", type=Path)
    ap.add_argument("--fontes", type=Path)
    a = ap.parse_args()

    aqui = Path(__file__).parent
    regras = [x.strip() for x in (aqui / "exclusoes.txt").read_text("utf-8").splitlines() if x.strip() and x[0] != "#"]
    excluidos = {x for x in regras if not x.startswith("=")}      # o domínio e tudo abaixo dele
    exatos = {x[1:] for x in regras if x.startswith("=")}         # só o endereço exato (hospedagem gratuita)

    def ler(nome: str, url: str) -> bytes:
        return (a.fontes / nome).read_bytes() if a.fontes else baixar(url)

    partes = ler(MANIFESTO, REPO + PASTA + MANIFESTO).decode("utf-8").split()
    partes = list(dict.fromkeys(Path(p).name for p in partes if p.endswith(".txt")))
    if not partes:
        sys.exit("ERRO: o manifesto da Phishing.Database não lista nenhum arquivo.")
    linhas = [l for p in partes for l in ler(p, REPO + PASTA + p).decode("utf-8", "replace").splitlines()]
    csv = zipfile.ZipFile(io.BytesIO(ler("top-1m.csv.zip", TRANCO))).read("top-1m.csv").decode("utf-8")
    top = {l.split(",", 1)[1].strip() for l in csv.splitlines()[:TOP] if "," in l}
    if len(top) < TOP // 2:
        sys.exit("ERRO: a lista de sites populares veio incompleta.")

    hosts = limpar(linhas, excluidos, top | exatos)
    ids = sorted({impressao(h) for h in hosts})
    if not MINIMO <= len(ids) <= MAXIMO:
        sys.exit(f"ERRO: {len(ids)} domínios, fora do esperado. Nada foi gerado.")
    dados = b"".join(i.to_bytes(6, "big") for i in ids)

    a.saida.mkdir(parents=True, exist_ok=True)
    (a.saida / "base.bin").write_bytes(dados)
    (a.saida / "base.json").write_text(json.dumps({
        "formato": 1, "gerado": datetime.now(timezone.utc).isoformat(timespec="seconds"), "total": len(ids),
        "sha256": hashlib.sha256(dados).hexdigest(), "arquivo": "base.bin",
        "fonte": "Phishing.Database", "licenca": "MIT",
    }, indent=1), "utf-8")
    print(f"{len(linhas)} linhas na fonte, {len(ids)} domínios na base, {len(dados) / 1e6:.2f} MB")


if __name__ == "__main__":
    main()
