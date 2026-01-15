"""
JWT token utilities for authentication.
"""

import jwt
from datetime import datetime, timedelta
from typing import Dict, Optional
from app.core.settings import settings
import logging

logger = logging.getLogger(__name__)


def create_access_token(user_id: str, phone_number: str) -> str:
    """
    Create a JWT access token.
    
    Args:
        user_id: User ID
        phone_number: User's phone number
    
    Returns:
        JWT access token string
    """
    expire = datetime.utcnow() + timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,  # Subject (user ID)
        "phone_number": phone_number,
        "type": "access",
        "exp": expire,
        "iat": datetime.utcnow()
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token


def create_refresh_token(user_id: str, phone_number: str) -> str:
    """
    Create a JWT refresh token.
    
    Args:
        user_id: User ID
        phone_number: User's phone number
    
    Returns:
        JWT refresh token string
    """
    expire = datetime.utcnow() + timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS)
    payload = {
        "sub": user_id,  # Subject (user ID)
        "phone_number": phone_number,
        "type": "refresh",
        "exp": expire,
        "iat": datetime.utcnow()
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token


def decode_token(token: str) -> Optional[Dict]:
    """
    Decode and verify a JWT token.
    
    Args:
        token: JWT token string
    
    Returns:
        Decoded token payload or None if invalid
    """
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        logger.warning("Token has expired")
        return None
    except jwt.InvalidTokenError:
        logger.warning("Invalid token")
        return None


def get_user_id_from_token(token: str) -> Optional[str]:
    """
    Extract user ID from JWT token.
    
    Args:
        token: JWT token string
    
    Returns:
        User ID or None if token is invalid
    """
    payload = decode_token(token)
    if payload:
        return payload.get("sub")
    return None
