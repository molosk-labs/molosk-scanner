import json
import sys

from calculo import maior, media


def principal(caminho):
    with open(caminho, encoding="utf-8") as arquivo:
        valores = json.load(arquivo)
    return {"media": media(valores), "maior": maior(valores)}


if __name__ == "__main__":
    sys.stdout.write(json.dumps(principal(sys.argv[1])))
