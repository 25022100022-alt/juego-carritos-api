from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
import psycopg2
from psycopg2.extras import RealDictCursor
import os

# configuración de seguridad y JWT
SECRET_KEY = os.getenv("SECRET_KEY", "super_secreto_para_el_juego_2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 # el token dura 1 hora

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

app = FastAPI(title="Game API")

# conexión a la base de datos (Neon)
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://neondb_owner:npg_wE4vhrzJI2ix@ep-blue-breeze-arfvv29e-pooler.c-4.us-west-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require")

def get_db_connection():
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    return conn

# modelos de datos
class UsuarioCreate(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class PuntajeCreate(BaseModel):
    puntos: int

# funciones de utilidad para manejo de contraseñas y JWTs
def verificar_password(password_plana, password_encriptada):
    return pwd_context.verify(password_plana, password_encriptada)

def obtener_password_hash(password):
    return pwd_context.hash(password)

def crear_token_jwt(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# endpoints de la API
@app.post("/registro")
def registrar_usuario(user: UsuarioCreate):
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        
        # Verificar si el usuario ya existe
        cur.execute("SELECT * FROM usuarios WHERE username = %s", (user.username,))
        if cur.fetchone():
            conn.close()
            raise HTTPException(status_code=400, detail="El usuario ya existe")
        
        # Encriptar contraseña y guardar
        hashed_password = obtener_password_hash(user.password)
        cur.execute(
            "INSERT INTO usuarios (username, password_hash) VALUES (%s, %s) RETURNING id",
            (user.username, hashed_password)
        )
        nuevo_id = cur.fetchone()["id"]
        conn.commit()
        cur.close()
        conn.close()
        
        return {"mensaje": "Usuario registrado con éxito", "id": nuevo_id}
    
    except Exception as e:
        # Esto imprimirá el error REAL en la terminal de Python
        print(f"ERROR REAL EN LA BASE DE DATOS: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = get_db_connection()
    cur = conn.cursor()
    
    # buscar usuario
    cur.execute("SELECT * FROM usuarios WHERE username = %s", (form_data.username,))
    user = cur.fetchone()
    cur.close()
    conn.close()
    
    # validar usuario y contraseña
    if not user or not verificar_password(form_data.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario o contraseña incorrectos",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # crear y devolver el Token JWT
    access_token = crear_token_jwt(data={"sub": user["username"], "id": user["id"]})
    return {"access_token": access_token, "token_type": "bearer"}

# función para verificar el Token en rutas protegidas
def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token inválido o expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: int = payload.get("id")
        if username is None or user_id is None:
            raise credentials_exception
        return {"username": username, "id": user_id}
    except JWTError:
        raise credentials_exception

@app.post("/guardar-puntaje")
def guardar_puntaje(puntaje: PuntajeCreate, current_user: dict = Depends(get_current_user)):
    # esta ruta SOLO funciona si el usuario envía un Token JWT válido
    conn = get_db_connection()
    cur = conn.cursor()
    
    cur.execute(
        "INSERT INTO puntajes (usuario_id, puntos) VALUES (%s, %s) RETURNING id",
        (current_user["id"], puntaje.puntos)
    )
    conn.commit()
    cur.close()
    conn.close()
    
    return {"mensaje": "Puntaje guardado", "puntos": puntaje.puntos}

@app.get("/mejor-puntaje")
def obtener_mejor_puntaje(current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    cur = conn.cursor()
    
    # Buscamos el puntaje máximo del usuario logueado
    cur.execute(
        "SELECT MAX(puntos) as record FROM puntajes WHERE usuario_id = %s",
        (current_user["id"],)
    )
    record = cur.fetchone()["record"]
    cur.close()
    conn.close()
    
    return {"record": record if record else 0}