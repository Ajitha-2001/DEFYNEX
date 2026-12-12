from fastapi import APIRouter, Depends, HTTPException

from .. import auth, ioc, schemas
from ..rate_limit import limit_ioc

router = APIRouter(prefix="/api/ioc", tags=["ioc"])


@router.post(
    "/analyze",
    response_model=schemas.IOCResult,
    dependencies=[Depends(auth.require_analyst), Depends(limit_ioc)],
)
def analyze_ioc(body: schemas.IOCQuery):
    value = body.value.strip()
    if not value:
        raise HTTPException(400, "value must not be empty")
    return ioc.analyze(value, body.type)
