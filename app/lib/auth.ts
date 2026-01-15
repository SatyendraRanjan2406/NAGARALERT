/**
 * Authentication utilities and API functions.
 */

import { API_BASE_URL } from "./config";

export interface AuthUser {
  id: string;
  phone_number: string;
  name?: string;
  is_verified: boolean;
  created_at: string;
  last_login_at?: string;
}

export interface AuthResponse {
  success: boolean;
  message: string;
  user?: AuthUser;
  access_token?: string;
  refresh_token?: string;
  token?: string; // Deprecated - kept for backward compatibility
}

export interface OTPResponse {
  success: boolean;
  message: string;
  otp?: string; // Only in development - remove in production
  expires_in_minutes?: number;
}

/**
 * Send OTP to phone number.
 */
export async function sendOTP(phoneNumber: string): Promise<OTPResponse> {
  try {
    const response = await fetch(`${API_BASE_URL}/auth/send-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone_number: phoneNumber }),
    });

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.detail || "Failed to send OTP");
    }

    return await response.json();
  } catch (error) {
    console.error("sendOTP error:", error);
    throw error;
  }
}

/**
 * Verify OTP and authenticate user.
 */
export async function verifyOTP(phoneNumber: string, otp: string): Promise<AuthResponse> {
  try {
    const response = await fetch(`${API_BASE_URL}/auth/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone_number: phoneNumber, otp }),
    });

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.detail || "Failed to verify OTP");
    }

    const data = await response.json();
    
    // Store access token, refresh token, and user in localStorage
    if (data.access_token && data.user) {
      localStorage.setItem("auth_token", data.access_token);
      localStorage.setItem("refresh_token", data.refresh_token || "");
      localStorage.setItem("auth_user", JSON.stringify(data.user));
    } else if (data.token && data.user) {
      // Fallback for backward compatibility
      localStorage.setItem("auth_token", data.token);
      localStorage.setItem("auth_user", JSON.stringify(data.user));
    }

    return data;
  } catch (error) {
    console.error("verifyOTP error:", error);
    throw error;
  }
}

/**
 * Get current authenticated user from localStorage.
 */
export function getCurrentUser(): AuthUser | null {
  try {
    const userStr = localStorage.getItem("auth_user");
    if (!userStr) return null;
    return JSON.parse(userStr) as AuthUser;
  } catch {
    return null;
  }
}

/**
 * Get auth token from localStorage.
 */
export function getAuthToken(): string | null {
  return localStorage.getItem("auth_token");
}

/**
 * Get refresh token from localStorage.
 */
export function getRefreshToken(): string | null {
  return localStorage.getItem("refresh_token");
}

/**
 * Check if user is authenticated.
 */
export function isAuthenticated(): boolean {
  return getCurrentUser() !== null && getAuthToken() !== null;
}

/**
 * Logout user (clear localStorage).
 */
export function logout(): void {
  localStorage.removeItem("auth_token");
  localStorage.removeItem("refresh_token");
  localStorage.removeItem("auth_user");
}
