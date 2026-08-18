# Phần 1: Phát hiện lỗi

# lỗi nằm ở  payload = jwt.get_unverified_claims(token) 
# get_unverified_claims() không an toàn vì hàm này chỉ đọc nội dung Payload của JWT mà không kiểm tra tính xác thực của token. Do đó, kẻ tấn công có thể sửa nội dung Payload như sub để giả mạo người dùng hoặc sử dụng token đã hết hạn

# 1. Test case: Token hợp lệ
# Cách test: GET /issue-token/alice
# Kết quả mong đợi: 200 OK, trả về thông tin Alice.
# Kết quả thực tế: 200 OK → Đúng.

# 2. Test case: Token hết hạn
# Cách test: GET /issue-token/alice?expired=true
# Kết quả mong đợi: 401 Unauthorized vì token đã hết hạn.
# Kết quả thực tế: 200 OK → Sai.

# 3. Test case: Tài khoản bị khóa
# Cách test: GET /issue-token/bob
# Kết quả mong đợi: 403 Forbidden vì tài khoản đã bị khóa.
# Kết quả thực tế: 200 OK → Sai.

# Phần 2: Sửa lỗi
from datetime import datetime, timedelta, timezone
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
app = FastAPI()
SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

 

USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,

    },

    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}

 

 

@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):
    if username not in USERS:
        raise HTTPException(status_code=404, detail="User not found")
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30

    )

 

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }



def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token", headers={"WWW-Authenticate": "Bearer"},)
    try:
        payload = jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise credentials_exception 

    except JWTError:
        raise credentials_exception

    user = USERS.get(username)
    if user is None:
        raise credentials_exception

    if not user["is_active"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,detail="User account is inactive")
    return user

@app.get("/users/me")
def read_current_user(current_user: dict = Depends(get_current_user)):
    return current_user