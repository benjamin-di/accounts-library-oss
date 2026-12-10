"""Public institution decoder registry (PayPal, Revolut, Deutsche Bank)."""

from __future__ import annotations

from accounts_library.decoders import DecoderRegistry, DecoderSpec
from accounts_library.decoders.institutions.deutsche_bank import DEUTSCHE_BANK_DECODER
from accounts_library.decoders.institutions.paypal import PAYPAL_ACTIVITY_DECODER
from accounts_library.decoders.institutions.revolut import (
    REVOLUT_DECODER,
    REVOLUT_SAVINGS_DECODER,
)
from accounts_library.decoders.institutions.revolut_statement_pdf import (
    REVOLUT_STATEMENT_PDF_DECODER,
)

PUBLIC_INSTITUTION_DECODERS: tuple[DecoderSpec, ...] = (
    DEUTSCHE_BANK_DECODER,
    PAYPAL_ACTIVITY_DECODER,
    REVOLUT_DECODER,
    REVOLUT_SAVINGS_DECODER,
    REVOLUT_STATEMENT_PDF_DECODER,
)


def register_institution_decoders(registry: DecoderRegistry) -> None:
    """Register all public institution decoders onto `registry`."""
    for spec in PUBLIC_INSTITUTION_DECODERS:
        registry.register(spec)
