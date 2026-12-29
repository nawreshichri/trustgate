# -*- coding: utf-8 -*-
"""
scoring.py — Proxy module.
risk_engine.py importe depuis app.services.scoring.
Ce fichier reexporte tout depuis scoring_modules.py.
"""
from app.services.scoring_modules import (
    CRITICAL_ACTIONS,
    HIGH_RISK_ACTIONS,
    ScoringContext,
    score_identity,
    score_biometric,
    score_device,
    score_history,
    ml_scorer,
    record_approved_event,
)

__all__ = [
    "CRITICAL_ACTIONS",
    "HIGH_RISK_ACTIONS",
    "ScoringContext",
    "score_identity",
    "score_biometric",
    "score_device",
    "score_history",
    "ml_scorer",
    "record_approved_event",
]
