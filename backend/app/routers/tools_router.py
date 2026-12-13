from fastapi import APIRouter, Depends

from .. import ai_assistant, auth, decoder, email_analyzer, schemas
from ..rate_limit import limit_ai, limit_tools

router = APIRouter(prefix="/api/tools", tags=["tools"])


@router.post("/email", dependencies=[Depends(limit_tools)])
def analyze_email(body: schemas.ToolIn):
    """Open to everyone: offline header/link/attachment analysis of a pasted email."""
    return email_analyzer.analyze_email(body.text)


@router.post("/decode", dependencies=[Depends(limit_tools)])
def decode_command(body: schemas.ToolIn):
    """Open to everyone: peels encoding layers and flags behaviour. Never executes anything."""
    return decoder.decode(body.text)


@router.post("/phishing-explain", dependencies=[Depends(limit_ai)])
def phishing_explain(body: schemas.PhishIn, actor=Depends(auth.ai_actor)):
    """Account required (spends AI quota): plain-language verdict plus what to do."""
    analysis = email_analyzer.analyze_email(body.text)
    explanation, ai = ai_assistant.explain_phishing(body.text, analysis)
    steps = {
        "Likely Phishing": ["Do not click any links or open attachments.",
                            "Do not reply or share passwords, codes or payment details.",
                            "Report it as phishing in your mail app, then delete it.",
                            "If you already clicked or entered a password, change it now and enable two-step verification."],
        "Suspicious": ["Do not click links in the message. Go to the company's website by typing the address yourself.",
                       "Contact the sender through a phone number or app you already trust.",
                       "When unsure, report it to your IT or security team."],
    }.get(analysis["verdict"], ["If the message asks for money or a password, confirm it through another channel first.",
                                "Keep your software and two-step verification up to date."])
    return {**analysis, "explanation": explanation, "what_to_do": steps, "ai_generated": ai}
