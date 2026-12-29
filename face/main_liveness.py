"""
FACE RECOGNITION + LIVENESS UI WITH DIRECT VERIFY + 10s TIMEOUT
"""

from fastapi import FastAPI, File, UploadFile, Form, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import HTMLResponse
from deepface import DeepFace

import psycopg2
import numpy as np
import tempfile
import base64
import json
import cv2
import os
from typing import List

# ===================== CONFIG =====================
DB_HOST = os.environ.get("DB_HOST", "postgres")
DB_PORT = int(os.environ.get("DB_PORT", 5432))
DB_NAME = os.environ.get("DB_NAME", "facedb")
DB_USER = os.environ.get("DB_USER", "faceuser")
DB_PASSWORD = os.environ["DB_PASSWORD"]

MODEL_NAME = "Facenet512"

app = FastAPI(title="Face Recognition + Liveness", version="2.6")

# ===================== DATABASE =====================
def get_db():
    return psycopg2.connect(
        host=DB_HOST, port=DB_PORT, database=DB_NAME,
        user=DB_USER, password=DB_PASSWORD
    )

def init_db():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS face_embeddings (
                user_id TEXT PRIMARY KEY,
                embedding JSONB NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            )
        """)
        conn.commit()
        cur.close()
        conn.close()
        print("✅ Database ready")
    except Exception as e:
        print("⚠️ DB Error:", e)

init_db()

# ===================== HELPERS =====================
def save_tmp(file_bytes):
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".jpg")
    tmp.write(file_bytes)
    tmp.close()
    return tmp.name

def cosine(a, b):
    a = np.array(a)
    b = np.array(b)
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b)))

def get_embedding(path):
    try:
        reps = DeepFace.represent(
            img_path=path,
            model_name=MODEL_NAME,
            enforce_detection=False,
            detector_backend="opencv"
        )
        return reps[0]["embedding"]
    except:
        return None

# ===================== REGISTER =====================
@app.post("/face/register")
async def register(user_id: str = Form(...), image: UploadFile = File(...)):
    file_bytes = await image.read()
    tmp_path = save_tmp(file_bytes)
    try:
        embedding = get_embedding(tmp_path)
        if not embedding:
            return {"status": "error", "message": "No face detected"}

        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO face_embeddings(user_id, embedding)
            VALUES (%s, %s)
            ON CONFLICT(user_id) DO UPDATE SET embedding = EXCLUDED.embedding
        """, (user_id, json.dumps(embedding)))
        conn.commit()
        cur.close()
        conn.close()

        return {"status": "registered", "user_id": user_id, "message": "Face registered successfully"}
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

# ===================== LIVENESS WEBSOCKET =====================
sessions = {}

@app.websocket("/ws/liveness/{session_id}")
async def websocket_liveness(websocket: WebSocket, session_id: str):
    await websocket.accept()
    sessions[session_id] = {
        "frames": [],
        "eye_states": [],
        "movement_scores": [],
        "last_face_center": None
    }

    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
    eye_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_eye.xml")

    try:
        while True:
            data = await websocket.receive_text()
            if "," in data:
                data = data.split(",")[1]

            frame_bytes = base64.b64decode(data)
            np_arr = np.frombuffer(frame_bytes, np.uint8)
            frame = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
            if frame is None:
                continue

            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            state = sessions[session_id]

            faces = face_cascade.detectMultiScale(gray, 1.1, 5)
            face_detected = len(faces) > 0

            if face_detected:
                x, y, w, h = faces[0]
                center = (x + w//2, y + h//2)
                
                if state["last_face_center"] is not None:
                    movement = np.linalg.norm(np.array(center) - np.array(state["last_face_center"]))
                    state["movement_scores"].append(float(movement))
                state["last_face_center"] = center

                roi_gray = gray[y:y+h, x:x+w]
                eyes = eye_cascade.detectMultiScale(roi_gray, 1.1, 4)
                state["eye_states"].append(len(eyes))

                if len(state["frames"]) < 12:
                    state["frames"].append(frame_bytes)

            blink_score = min(len([e for e in state["eye_states"][-15:] if e == 0]) * 12, 45)
            movement_score = min(sum(state["movement_scores"][-10:]) * 1.8, 40) if state["movement_scores"] else 0
            stability_score = 20 if face_detected else 0

            total_score = blink_score + movement_score + stability_score
            is_live = bool(total_score >= 60)

            await websocket.send_json({
                "liveness_score": round(float(total_score), 1),
                "blink_score": round(float(blink_score), 1),
                "movement_score": round(float(movement_score), 1),
                "is_live": is_live,
                "face_detected": bool(face_detected)
            })
    except WebSocketDisconnect:
        sessions.pop(session_id, None)

# ===================== VERIFY LIVENESS =====================
@app.post("/face/verify-liveness")
async def verify_liveness(user_id: str = Form(...), video_frames: List[UploadFile] = File(...)):
    if len(video_frames) < 3:
        raise HTTPException(400, "At least 3 frames required")

    best_embedding = None
    for file in video_frames:
        content = await file.read()
        tmp_path = save_tmp(content)
        embedding = get_embedding(tmp_path)
        os.remove(tmp_path)
        if embedding:
            best_embedding = embedding
            break

    if not best_embedding:
        raise HTTPException(400, "No face detected")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT embedding FROM face_embeddings WHERE user_id = %s", (user_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        raise HTTPException(404, "User not found")

    similarity = cosine(row[0], best_embedding)
    match = bool(similarity > 0.55)

    return {
        "success": True,
        "match": match,
        "similarity": round(float(similarity), 4),
        "threshold": 0.55,
        "user_id": user_id,
        "message": "✅ Same person" if match else "❌ Different person"
    }

# ===================== LIVENESS UI (avec timeout modifié) =====================
@app.get("/liveness-ui", response_class=HTMLResponse)
async def liveness_ui():
    return """
<!DOCTYPE html>
<html>
<head>
    <title>Liveness + Identity Check</title>
    <style>
        body { background:#111; color:white; font-family:Arial; text-align:center; }
        video { width:720px; border:4px solid #0ff; border-radius:12px; margin:20px; }
        button { padding:12px 24px; margin:8px; font-size:16px; cursor:pointer; border:none; border-radius:8px; }
        .success { background:#0a0; } .danger { background:#a00; } .verify { background:#06f; }
        #status { font-size:20px; margin:15px; min-height:340px; }
        #result { margin-top:20px; padding:15px; border-radius:10px; font-size:18px; }
    </style>
</head>
<body>
    <h1> Liveness + Identity Verification </h1>
    <video id="video" autoplay muted></video><br>
    
    <button onclick="startCamera()">📹 Start Camera</button>
    <button onclick="startLiveness()" class="success" id="startBtn">▶️ Start Liveness</button>
    <button onclick="stopLiveness()" class="danger" id="stopBtn" style="display:none;">⏹️ Stop</button>
    <button id="verifyBtn" onclick="verifyIdentity()" class="verify" style="display:none;">🔍 Verify Identity</button>

    <div id="status"></div>
    <div id="result"></div>

    <script>
    let video = document.getElementById("video");
    let socket = null;
    let userId = null;
    let collectedFrames = [];
    let intervalId = null;
    let timeoutId = null;

    async function startCamera() {
        const stream = await navigator.mediaDevices.getUserMedia({ video: true });
        video.srcObject = stream;
        userId = prompt("Enter User ID to verify:");
        if (!userId) alert("User ID is required!");
    }

    function startLiveness() {
        if (!video.srcObject) return alert("Start camera first!");
        if (!userId) return alert("Please enter User ID first!");

        collectedFrames = [];
        document.getElementById("startBtn").style.display = "none";
        document.getElementById("stopBtn").style.display = "inline-block";
        document.getElementById("verifyBtn").style.display = "none";
        document.getElementById("result").innerHTML = "";

        socket = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/liveness/" + crypto.randomUUID());
        
        socket.onopen = () => {
            intervalId = setInterval(() => {
                let canvas = document.createElement("canvas");
                canvas.width = video.videoWidth || 640;
                canvas.height = video.videoHeight || 480;
                let ctx = canvas.getContext("2d");
                ctx.drawImage(video, 0, 0);
                let dataUrl = canvas.toDataURL("image/jpeg", 0.85);
                socket.send(dataUrl);

                if (collectedFrames.length < 12) {
                    collectedFrames.push(dataUrl);
                }
            }, 200);

            // Timeout 10 secondes
            timeoutId = setTimeout(() => {
                stopLiveness();
                document.getElementById("result").innerHTML = `
                    <div style="background:#a00; color:white; padding:15px; border-radius:10px;">
                        <h2>❌ Liveness Test Échoué</h2>
                        <h3>Pas de vivacité détectée</h3>
                        <p>Veuillez réessayer avec plus de mouvement et clignements d'yeux.</p>
                    </div>`;
            }, 10000);
        };

        socket.onmessage = (event) => {
            let data = JSON.parse(event.data);
            let html = `
                <h2>Liveness Score: ${data.liveness_score}</h2>
                <h3>Blink: ${data.blink_score}</h3>
                <h3>Movement: ${data.movement_score}</h3>
                <h1 style="color:${data.is_live ? 'lime' : 'orange'}">
                    ${data.is_live ? '✅ LIVE PERSON DETECTED' : '⏳ Checking...'}
                </h1>
            `;
            document.getElementById("status").innerHTML = html;

            if (data.is_live) {
                clearTimeout(timeoutId);
                document.getElementById("verifyBtn").style.display = "inline-block";
            }
        };
    }

    function stopLiveness() {
        if (timeoutId) clearTimeout(timeoutId);
        if (intervalId) clearInterval(intervalId);
        if (socket) socket.close();
        
        document.getElementById("startBtn").style.display = "inline-block";
        document.getElementById("stopBtn").style.display = "none";
    }

    async function verifyIdentity() {
        if (!userId || collectedFrames.length < 5) {
            return alert("Not enough frames or User ID missing");
        }

        stopLiveness();

        const formData = new FormData();
        formData.append("user_id", userId);

        for (let i = 0; i < Math.min(8, collectedFrames.length); i++) {
            let res = await fetch(collectedFrames[i]);
            let blob = await res.blob();
            formData.append("video_frames", blob, `frame_${i}.jpg`);
        }

        document.getElementById("result").innerHTML = "<p>🔄 Verification in progress...</p>";

        try {
            const response = await fetch("/face/verify-liveness", {
                method: "POST",
                body: formData
            });
            const result = await response.json();

            let color = result.match ? "lime" : "red";
            document.getElementById("result").innerHTML = `
                <div style="background:#222; color:${color}; padding:15px; border-radius:10px;">
                    <h2>${result.message}</h2>
                    <h3>Similarity Score: <b>${result.similarity}</b> / 1.0</h3>
                    <p>Threshold: ${result.threshold}</p>
                </div>
            `;
        } catch (e) {
            document.getElementById("result").innerHTML = `<p style="color:red;">❌ Error during verification</p>`;
        }
    }
    </script>
</body>
</html>
    """

@app.get("/")
def root():
    return {"status": "RUNNING", "docs": "/docs", "liveness_ui": "/liveness-ui"}

@app.get("/health")
def health():
    return {"status": "ok", "version": "2.6"}