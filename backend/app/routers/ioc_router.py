from fastapi import APIRouter, HTTPException
from .. import schemas, ioc

router = APIRouter(prefix="/api/ioc", tags=["ioc"])

ALLOWED_TYPES = {"ip", "url", "hash"}


@router.post("/analyze", response_model=schemas.IOCResult)
def analyze_ioc(body: schemas.IOCQuery):
    if body.type not in ALLOWED_TYPES:
        raise HTTPException(400, "type must be ip, url, or hash")
    value = body.value.strip()
    if not value:
        raise HTTPException(400, "value must not be empty")
    result = ioc.analyze(value, body.type)
    return result
