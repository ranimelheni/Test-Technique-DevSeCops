"""API minimale de devis d'assurance (démonstration uniquement)."""
from enum import Enum

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="Devis en ligne", version="1.0.0")


class Produit(str, Enum):
    auto = "auto"
    habitation = "habitation"


BASE = {Produit.auto: 600.0, Produit.habitation: 250.0}


class DemandeDevis(BaseModel):
    produit: Produit
    age: int = Field(ge=18, le=100)
    sinistres: int = Field(default=0, ge=0, le=20)


class Devis(BaseModel):
    produit: Produit
    prime_annuelle: float
    devise: str = "TND"


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/devis")
def devis(demande: DemandeDevis) -> Devis:
    coefficient = 1.0 + 0.15 * demande.sinistres
    if demande.age < 25:
        coefficient += 0.30
    prime = round(BASE[demande.produit] * coefficient, 2)
    return Devis(produit=demande.produit, prime_annuelle=prime)
