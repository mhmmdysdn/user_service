import azure.functions as func
import logging
import json
import os
import uuid
import bcrypt
from azure.cosmos import CosmosClient, exceptions

app = func.FunctionApp()

# --- 1. KONFIGURASI DATABASE ---
# Pastikan nama ini SAMA PERSIS dengan yang ada di Azure Portal
COSMOS_CONN_STR = os.environ.get('COSMOS_CONNECTION_STRING')
DB_NAME = "VideoMetadataDB"
CONTAINER_NAME = "Users"

# --- 2. INISIALISASI KONEKSI (Global) ---
container = None
try:
    client = CosmosClient.from_connection_string(COSMOS_CONN_STR)
    database = client.get_database_client(DB_NAME)
    container = database.get_container_client(CONTAINER_NAME)
    logging.info("Berhasil terhubung ke Cosmos DB")
except Exception as e:
    logging.error(f"Gagal koneksi ke Database: {e}")


# --- 3. FUNCTION REGISTER (Membuat User Baru) ---
@app.route(route="register", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST"])
def register_user(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Memproses registrasi user baru.')

    try:
        req_body = req.get_json()
        username = req_body.get('username')
        email = req_body.get('email')
        password = req_body.get('password')

        if not username or not email or not password:
            return func.HttpResponse(
                json.dumps({"error": "Harap isi username, email, dan password"}),
                status_code=400
            )

        # Cek apakah email sudah ada (opsional tapi bagus)
        query = "SELECT * FROM c WHERE c.email = @email"
        params = [{"name": "@email", "value": email}]
        existing_users = list(container.query_items(query=query, parameters=params, enable_cross_partition_query=True))
        
        if len(existing_users) > 0:
            return func.HttpResponse(
                json.dumps({"error": "Email sudah terdaftar"}),
                status_code=409
            )

        # PENTING: Hash Password
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

        new_user = {
            "id": str(uuid.uuid4()),
            "username": username,
            "email": email,
            "password": hashed_password, # Simpan yang sudah di-acak
            "type": "user"
        }

        container.create_item(body=new_user)

        return func.HttpResponse(
            json.dumps({"message": "Registrasi Berhasil", "user_id": new_user['id']}),
            status_code=201,
            mimetype="application/json"
        )

    except Exception as e:
        logging.error(f"Error Register: {str(e)}")
        return func.HttpResponse(f"Error internal: {str(e)}", status_code=500)


# --- 4. FUNCTION LOGIN (Masuk & Cek Password) ---
@app.route(route="login", auth_level=func.AuthLevel.ANONYMOUS, methods=["POST"])
def login_user(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Memproses login user.')

    try:
        req_body = req.get_json()
        email = req_body.get('email')
        password = req_body.get('password')

        if not email or not password:
            return func.HttpResponse(
                json.dumps({"error": "Email dan password wajib diisi"}),
                status_code=400
            )

        # Cari user berdasarkan Email
        query = "SELECT * FROM c WHERE c.email = @email"
        params = [{"name": "@email", "value": email}]
        
        items = list(container.query_items(
            query=query, 
            parameters=params, 
            enable_cross_partition_query=True
        ))

        # Jika email tidak ditemukan
        if not items:
            logging.warning(f"Login gagal: Email {email} tidak ditemukan.")
            return func.HttpResponse(
                json.dumps({"error": "Email atau password salah"}),
                status_code=401,
                mimetype="application/json"
            )

        user_data = items[0]
        stored_password_hash = user_data.get('password')

        # Cek kesesuaian Password
        if bcrypt.checkpw(password.encode('utf-8'), stored_password_hash.encode('utf-8')):
            logging.info(f"Login sukses untuk user: {user_data['username']}")
            
            return func.HttpResponse(
                json.dumps({
                    "message": "Login berhasil",
                    "user_id": user_data['id'],
                    "username": user_data['username']
                }),
                status_code=200,
                mimetype="application/json"
            )
        else:
            logging.warning(f"Login gagal: Password salah untuk email {email}.")
            return func.HttpResponse(
                json.dumps({"error": "Email atau password salah"}),
                status_code=401,
                mimetype="application/json"
            )

    except Exception as e:
        logging.error(f"Error Login: {str(e)}")
        return func.HttpResponse(f"Error internal: {str(e)}", status_code=500)