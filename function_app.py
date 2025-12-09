import azure.functions as func
import logging
import json
import uuid
import bcrypt
from azure.cosmos import CosmosClient, exceptions

app = func.FunctionApp()

# --- 1. KONFIGURASI DATABASE ---
# Saya sudah masukkan string koneksi Anda agar tidak error "NoneType"
COSMOS_CONN_STR = "AccountEndpoint=https://tiktok.documents.azure.com:443/;AccountKey=OYNwhYosf6V4QaDxBIjgm2FkZXw53W0pErxYJyMKVZEGhXsdYhNLeOWvvq77DiWqpgu0uc4KrzPiACDb3WfdwQ==;"
DB_NAME = "VideoMetadataDB"
CONTAINER_NAME = "Users"

# --- 2. INISIALISASI KONEKSI ---
# Menggunakan try-except agar jika error, log-nya jelas
try:
    client = CosmosClient.from_connection_string(COSMOS_CONN_STR)
    database = client.get_database_client(DB_NAME)
    container = database.get_container_client(CONTAINER_NAME)
    logging.info("Berhasil terhubung ke Cosmos DB Users")
except Exception as e:
    logging.error(f"FATAL: Gagal koneksi ke Database: {e}")
    container = None

# --- 3. FUNCTION REGISTER ---
@app.route(route="register", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST"])
def register_user(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Start Register...')
    
    if not container:
        return func.HttpResponse("Database Connection Error", status_code=500)

    try:
        req_body = req.get_json()
        username = req_body.get('username')
        email = req_body.get('email')
        password = req_body.get('password')

        if not username or not email or not password:
            return func.HttpResponse(
                json.dumps({"error": "Data tidak lengkap"}), status_code=400
            )

        # Cek Email Duplikat
        query = "SELECT * FROM c WHERE c.email = @email"
        params = [{"name": "@email", "value": email}]
        existing = list(container.query_items(query=query, parameters=params, enable_cross_partition_query=True))
        
        if len(existing) > 0:
            return func.HttpResponse(json.dumps({"error": "Email sudah terdaftar"}), status_code=409)

        # Hash Password
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

        new_user = {
            "id": str(uuid.uuid4()),
            "username": username,
            "email": email,
            "password": hashed_password,
            "type": "user"
        }
        container.create_item(body=new_user)

        return func.HttpResponse(
            json.dumps({"message": "OK", "user_id": new_user['id']}),
            status_code=201
        )
    except Exception as e:
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)

# --- 4. FUNCTION LOGIN ---
@app.route(route="login", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST"])
def login_user(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Start Login...')

    if not container:
        return func.HttpResponse("Database Connection Error", status_code=500)

    try:
        req_body = req.get_json()
        email = req_body.get('email')
        password = req_body.get('password')

        if not email or not password:
            return func.HttpResponse(json.dumps({"error": "Email/Pass kosong"}), status_code=400)

        # Cari User
        query = "SELECT * FROM c WHERE c.email = @email"
        params = [{"name": "@email", "value": email}]
        items = list(container.query_items(query=query, parameters=params, enable_cross_partition_query=True))

        if not items:
            return func.HttpResponse(json.dumps({"error": "Email tidak ditemukan"}), status_code=401)

        user_data = items[0]
        
        # Cek Password
        if bcrypt.checkpw(password.encode('utf-8'), user_data['password'].encode('utf-8')):
            return func.HttpResponse(
                json.dumps({
                    "message": "Login berhasil",
                    "user_id": user_data['id'],
                    "username": user_data['username']
                }), status_code=200
            )
        else:
            return func.HttpResponse(json.dumps({"error": "Password salah"}), status_code=401)

    except Exception as e:
        logging.error(f"Login Error: {str(e)}")
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)