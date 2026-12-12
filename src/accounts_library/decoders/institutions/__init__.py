"""Public institution decoder registry (PayPal, Revolut, Deutsche Bank)."""

from __future__ import annotations

from accounts_library.decoders import DecoderRegistry, DecoderSpec
from accounts_library.decoders.institutions.deutsche_bank import DEUTSCHE_BANK_DECODER
from accounts_library.decoders.institutions.deutsche_bank_csv import DEUTSCHE_BANK_CSV_DECODER
from accounts_library.decoders.institutions.deutsche_bank_kontoauszug import (
    DEUTSCHE_BANK_KONTOAUSZUG_DECODER,
)
from accounts_library.decoders.institutions.paypal import PAYPAL_ACTIVITY_DECODER
from accounts_library.decoders.institutions.paypal_statement_pdf import (
    PAYPAL_STATEMENT_PDF_DECODER,
)
from accounts_library.decoders.institutions.revolut import (
    REVOLUT_DECODER,
    REVOLUT_SAVINGS_DECODER,
)
from accounts_library.decoders.institutions.revolut_statement_pdf import (
    REVOLUT_STATEMENT_PDF_DECODER,
)

PUBLIC_INSTITUTION_DECODERS: tuple[DecoderSpec, ...] = (
    DEUTSCHE_BANK_DECODER,
    DEUTSCHE_BANK_CSV_DECODER,
    DEUTSCHE_BANK_KONTOAUSZUG_DECODER,
    PAYPAL_ACTIVITY_DECODER,
    PAYPAL_STATEMENT_PDF_DECODER,
    REVOLUT_DECODER,
    REVOLUT_SAVINGS_DECODER,
    REVOLUT_STATEMENT_PDF_DECODER,
)


def register_institution_decoders(registry: DecoderRegistry) -> None:
    """Register all public institution decoders onto `registry`."""
    for spec in PUBLIC_INSTITUTION_DECODERS:
        registry.register(spec)
