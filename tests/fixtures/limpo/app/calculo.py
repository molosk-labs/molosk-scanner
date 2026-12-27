"""Funções de cálculo usadas pelo relatório mensal."""


def media(valores):
    if not valores:
        return 0.0
    return sum(valores) / len(valores)


def maior(valores):
    resultado = None
    for valor in valores:
        if resultado is None or valor > resultado:
            resultado = valor
    return resultado
