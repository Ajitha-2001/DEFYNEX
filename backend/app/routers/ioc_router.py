from fastapi import APIRouter
from .. import schemas, ioc

router = APIRouter(prefix="/api/ioc", tags=["ioc"])


@router.post("/analyze", response_model=schemas.IOCResult)
def analyze_ioc(body: schemas.IOCQuery):
    result = ioc.analyze(body.value.strip(), body.type)
    return result
