from pydantic import BaseModel, EmailStr


class Contract(BaseModel):
    user_id: str
    contract_id: str
    isim_id: str
    cin: str
    nom: str
    prenom: str
    date_naissance: str
    telephone: str
    email: EmailStr
    type_contrat: str
    type_offre: str
    type_paiement: str
    date_contrat: str
    date_activation_isim: str
