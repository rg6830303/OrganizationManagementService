# main.py
from fastapi import FastAPI, Depends, HTTPException, status, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import jwt
from datetime import datetime, timedelta
from typing import Optional
import bcrypt
import os
import uvicorn
from pymongo import MongoClient
from bson import ObjectId

# Security
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-prod")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# MongoDB Connection
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
client = MongoClient(MONGO_URI)
db = client["master_db"]  # Master database
orgs_collection = db["organizations"]  # Master collection for org metadata

app = FastAPI(title="Organization Management Service")

security = HTTPBearer()

class TokenData(BaseModel):
    email: str
    org_id: str

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> TokenData:
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        org_id: str = payload.get("org_id")
        if email is None or org_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return TokenData(email=email, org_id=org_id)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# Pydantic Models - Adjusted to match spec exactly where possible
class CreateOrgRequest(BaseModel):
    organization_name: str
    email: str  # admin email
    password: str  # admin password

class UpdateOrgRequest(BaseModel):
    organization_name: str  # new organization name (as per spec)
    email: str  # new admin email (as per spec)
    password: str  # new admin password (as per spec; if same, will re-hash but no issue)

class OrgResponse(BaseModel):
    id: str
    name: str
    collection_name: str
    email: str  # admin email

class LoginRequest(BaseModel):
    email: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

# OrgService Class - Modular, class-based as requested
class OrgService:
    def __init__(self, db):
        self.db = db
        self.orgs = db["organizations"]

    def hash_password(self, password: str) -> bytes:
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    def verify_password(self, plain_password: str, hashed_password: bytes) -> bool:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password)

    def create_org(self, req: CreateOrgRequest) -> OrgResponse:
        # Validate uniqueness of organization_name
        if self.orgs.find_one({"name": req.organization_name}):
            raise HTTPException(status_code=400, detail="Organization name already exists")

        # Hash password
        hashed_pw = self.hash_password(req.password)

        # Dynamically create new Mongo collection for the organization
        # Pattern: org_<organization_name> (lowercased, spaces to underscores)
        collection_name = f"org_{req.organization_name.lower().replace(' ', '_')}"
        dynamic_db = client["master_db"]  # Same DB for simplicity; connection details not needed here
        dynamic_coll = dynamic_db[collection_name]
        # Collection created empty (basic schema optional; kept empty)

        # Store in Master Database: org metadata, admin user creds (hashed), collection name
        # No separate connection details as all in same DB
        org_doc = {
            "name": req.organization_name,
            "collection_name": collection_name,
            "admin_email": req.email,
            "admin_hashed_password": hashed_pw,
            "created_at": datetime.utcnow()
        }
        result = self.orgs.insert_one(org_doc)
        org_id = str(result.inserted_id)

        # Return success with basic org metadata
        return OrgResponse(id=org_id, name=req.organization_name, collection_name=collection_name, email=req.email)

    def get_org(self, organization_name: str) -> OrgResponse:
        # Fetch from Master Database
        org_doc = self.orgs.find_one({"name": organization_name})
        if not org_doc:
            raise HTTPException(status_code=404, detail="Organization not found")
        return OrgResponse(
            id=str(org_doc["_id"]),
            name=org_doc["name"],
            collection_name=org_doc["collection_name"],
            email=org_doc["admin_email"]
        )

    def update_org(self, req: UpdateOrgRequest, current_email: str, current_org_id: str) -> OrgResponse:
        # Lookup current org using token's email (auth ensures it's the admin)
        current_org = self.orgs.find_one({"admin_email": current_email})
        if not current_org or str(current_org["_id"]) != current_org_id:
            raise HTTPException(status_code=404, detail="Organization not found")

        new_name = req.organization_name
        new_email = req.email
        new_hashed_pw = self.hash_password(req.password)  # Always hash new password

        # Validate new organization name does not already exist
        if self.orgs.find_one({"name": new_name}):
            raise HTTPException(status_code=400, detail="Organization name already exists")

        rename_required = new_name != current_org["name"]

        if rename_required:
            # Dynamically create new collection for the organization
            new_coll_name = f"org_{new_name.lower().replace(' ', '_')}"
            dynamic_db = client["master_db"]
            new_coll = dynamic_db[new_coll_name]

            # Sync existing data to the new collection
            old_coll = dynamic_db[current_org["collection_name"]]
            for doc in old_coll.find():
                # Avoid duplicate _id errors during insert
                doc_copy = doc.copy()
                doc_copy.pop("_id", None)
                new_coll.insert_one(doc_copy)

            # Drop old collection
            old_coll.drop()

            # Update master with new details
            update_doc = {
                "name": new_name,
                "collection_name": new_coll_name,
                "admin_email": new_email,
                "admin_hashed_password": new_hashed_pw,
                "updated_at": datetime.utcnow()
            }
        else:
            # No rename, just update email/password
            update_doc = {
                "admin_email": new_email,
                "admin_hashed_password": new_hashed_pw,
                "updated_at": datetime.utcnow()
            }

        self.orgs.update_one({"_id": ObjectId(current_org_id)}, {"$set": update_doc})

        updated_org = self.orgs.find_one({"_id": ObjectId(current_org_id)})
        return OrgResponse(
            id=str(updated_org["_id"]),
            name=updated_org["name"],
            collection_name=updated_org["collection_name"],
            email=updated_org["admin_email"]
        )

    def delete_org(self, organization_name: str, token_data: TokenData) -> dict:
        # Fetch org from master
        org_doc = self.orgs.find_one({"name": organization_name})
        if not org_doc:
            raise HTTPException(status_code=404, detail="Organization not found")

        org_id = str(org_doc["_id"])

        # Auth: Only authenticated user for this org
        if token_data.org_id != org_id:
            raise HTTPException(status_code=403, detail="Not authorized to delete this organization")

        # Handle deletion of relevant collections
        dynamic_db = client["master_db"]
        dynamic_coll = dynamic_db[org_doc["collection_name"]]
        dynamic_coll.drop()

        # Delete from master
        self.orgs.delete_one({"_id": ObjectId(org_id)})

        return {"message": "Organization deleted successfully"}

    def login(self, req: LoginRequest) -> Token:
        # Validate admin credentials
        org_doc = self.orgs.find_one({"admin_email": req.email})
        if not org_doc or not self.verify_password(req.password, org_doc["admin_hashed_password"]):
            raise HTTPException(status_code=401, detail="Invalid credentials")

        org_id = str(org_doc["_id"])

        # Return JWT containing admin identification (email as sub) and organization identifier/ID
        access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_access_token(
            data={"sub": req.email, "org_id": org_id}, expires_delta=access_token_expires
        )
        return Token(access_token=access_token)

# Instantiate service
org_service = OrgService(db)

# Routes - Endpoints match spec exactly
@app.post("/org/create", response_model=OrgResponse)
def create_org(req: CreateOrgRequest):
    return org_service.create_org(req)

@app.get("/org/get")
def get_org(organization_name: str = Query(..., description="organization_name")):
    return org_service.get_org(organization_name)

@app.put("/org/update", response_model=OrgResponse)
def update_org(
    req: UpdateOrgRequest,
    token_data: TokenData = Depends(verify_token)
):
    # Use token's email to identify current org for update (as auth is required implicitly for protected ops)
    return org_service.update_org(req, token_data.email, token_data.org_id)

@app.delete("/org/delete")
def delete_org(
    organization_name: str = Query(..., description="organization_name"),
    token_data: TokenData = Depends(verify_token)
):
    return org_service.delete_org(organization_name, token_data)

@app.post("/admin/login", response_model=Token)
def admin_login(req: LoginRequest):
    return org_service.login(req)

uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", 3000)))
