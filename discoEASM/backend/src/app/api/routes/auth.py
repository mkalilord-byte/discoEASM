from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from jwt import PyJWKClient
import secrets
import httpx
import jwt
import base64
import hashlib
from urllib.parse import urlencode
from app.api.deps import current_user
from app.core.security import create_access_token, hash_password, verify_password
from app.core.config import settings
from app.db import get_db
from app.models import User, IdpConfig, Group
from app.api.routes.admin import fernet

router = APIRouter(prefix="/auth", tags=["auth"])
class RegisterInput(BaseModel):
    email: EmailStr
    password: str

def state_signer(): return URLSafeTimedSerializer(settings.jwt_secret, salt="oidc-state")

@router.post("/register",status_code=201)
def register(data:RegisterInput,db:Session=Depends(get_db)):
    if db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True))): raise HTTPException(403,"Local registration disabled while OIDC is enabled")
    email=str(data.email).lower()
    if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,"Account already exists")
    group_count=db.query(Group).count()
    if group_count == 0:
        group=Group(name="Default"); db.add(group); db.flush(); group_id=group.id
    elif group_count == 1:
        group_id=db.scalar(select(Group.id).limit(1))
    else:
        raise HTTPException(403,"Self-registration is disabled for multi-group deployments; ask an administrator for an invitation")
    try: user=User(email=email,password_hash=hash_password(data.password),role="viewer",group_id=group_id)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
    db.add(user); db.commit(); db.refresh(user)
    return {"id":user.id,"email":user.email,"role":user.role}

@router.post("/token")
def login(form:OAuth2PasswordRequestForm=Depends(),db:Session=Depends(get_db)):
    if db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True))): raise HTTPException(403,"Password login disabled while OIDC is enabled")
    user=db.scalar(select(User).where(User.email==form.username.lower()))
    if not user or not user.is_active or not user.password_hash or not verify_password(form.password,user.password_hash): raise HTTPException(401,"Incorrect email or password")
    return {"access_token":create_access_token(str(user.id),user.role),"token_type":"bearer"}

@router.get("/me")
def me(user:User=Depends(current_user)): return {"id":user.id,"email":user.email,"role":user.role,"group_id":user.group_id}

@router.get("/oidc/status")
def oidc_status(db:Session=Depends(get_db)):
    c=db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True)))
    return {"enabled":bool(c)}

@router.get("/oidc/start")
def oidc_start(request:Request,db:Session=Depends(get_db)):
    c=db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True)))
    if not c: raise HTTPException(404,"OIDC is not enabled")
    nonce=secrets.token_urlsafe(24); verifier=secrets.token_urlsafe(48)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state=state_signer().dumps({"nonce":nonce,"verifier":verifier})
    with httpx.Client(timeout=10) as client: metadata=client.get(c.issuer_url+"/.well-known/openid-configuration").raise_for_status().json()
    callback=str(request.base_url).rstrip("/") + settings.api_prefix + "/auth/oidc/callback"
    query=urlencode({"client_id":c.client_id,"response_type":"code","scope":c.scopes,"redirect_uri":callback,"state":state,"nonce":nonce,"code_challenge":challenge,"code_challenge_method":"S256"})
    response=RedirectResponse(metadata["authorization_endpoint"]+"?"+query)
    response.set_cookie("oidc_state",state,httponly=True,secure=request.url.scheme=="https",samesite="lax",max_age=600)
    return response

@router.get("/oidc/callback")
def oidc_callback(request:Request,code:str,state:str,db:Session=Depends(get_db)):
    try: state_data=state_signer().loads(state,max_age=600)
    except (BadSignature,SignatureExpired) as exc: raise HTTPException(400,"Invalid or expired OIDC state") from exc
    if not secrets.compare_digest(request.cookies.get("oidc_state",""),state): raise HTTPException(400,"OIDC state does not match initiating browser session")
    c=db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True)))
    if not c: raise HTTPException(404,"OIDC is no longer enabled")
    with httpx.Client(timeout=15) as client:
        metadata=client.get(c.issuer_url+"/.well-known/openid-configuration").raise_for_status().json()
        secret=fernet().decrypt(c.client_secret_encrypted.encode()).decode()
        callback=str(request.base_url).rstrip("/") + settings.api_prefix + "/auth/oidc/callback"
        token=client.post(metadata["token_endpoint"],data={"grant_type":"authorization_code","code":code,"redirect_uri":callback,"client_id":c.client_id,"client_secret":secret,"code_verifier":state_data["verifier"]}).raise_for_status().json().get("id_token")
    if not token: raise HTTPException(401,"ID token missing")
    key=PyJWKClient(metadata["jwks_uri"]).get_signing_key_from_jwt(token)
    claims=jwt.decode(token,key.key,algorithms=["RS256","ES256"],audience=c.client_id,issuer=c.issuer_url,options={"require":["exp","iat","sub","iss","aud"]})
    if claims.get("nonce")!=state_data["nonce"] or claims.get("email_verified") is not True: raise HTTPException(401,"OIDC nonce or email verification failed")
    email=str(claims.get("email","")).lower()
    if not email: raise HTTPException(401,"OIDC email claim missing")
    user=db.scalar(select(User).where(User.oidc_issuer==c.issuer_url,User.oidc_subject==claims["sub"]))
    if not user:
        user=db.scalar(select(User).where(User.email==email))
        if user and (user.oidc_subject or not claims.get("email_verified")): raise HTTPException(409,"Cannot safely link this existing account")
        if not user:
            if not c.auto_provision: raise HTTPException(403,"Automatic provisioning disabled")
            user=User(email=email,password_hash="",role=c.default_role,group_id=c.default_group_id,oidc_issuer=c.issuer_url,oidc_subject=claims["sub"]); db.add(user)
        else: user.oidc_issuer=c.issuer_url; user.oidc_subject=claims["sub"]
    if not user.is_active: raise HTTPException(403,"Account disabled")
    db.commit()
    app_token=create_access_token(str(user.id),user.role)
    response=RedirectResponse(settings.frontend_url.rstrip("/") + "/#access_token=" + app_token)
    response.delete_cookie("oidc_state")
    return response
