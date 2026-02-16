<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Carbon\Carbon;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\ValidationException;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $request->validate([
            'name'=>'required|string',
            'email'=>'required|email|unique:users,email',
            'password'=>'required|min:6'
        ]);

        $user = User::create([
            'name'=>$request->name,
            'email'=>$request->email,
            'password'=>Hash::make($request->password),
            'role'=>'staff'
        ]);

        return response()->json(['user'=>$user], 201);
    }

    // Step 1: login -> generate OTP -> email
    public function login(Request $request)
    {
        $request->validate(['email'=>'required|email','password'=>'required']);
        $user = User::where('email', $request->email)->first();

        if(!$user || !Hash::check($request->password, $user->password)){
            throw ValidationException::withMessages(['email' => ['The provided credentials are incorrect.']]);
        }

        $otp = rand(100000, 999999);
        $user->otp = $otp;
        $user->otp_expires_at = Carbon::now()->addMinutes(5);
        $user->save();

        // Kirim email OTP (sinkron). Untuk development gunakan Mailtrap credentials di .env
        Mail::raw("Kode OTP Anda: {$otp}. Berlaku 5 menit.", function($message) use ($user) {
            $message->to($user->email)
                    ->subject('OTP Login - Restaurant App');
        });

        return response()->json(['message'=>'OTP sent to email', 'needs_2fa'=>true]);
    }

    // Step 2: verify otp -> issue token
    public function verifyOtp(Request $request)
    {
        $request->validate(['email'=>'required|email','otp'=>'required']);

        $user = User::where('email', $request->email)->first();
        if(!$user) return response()->json(['message'=>'User not found'], 404);

        if(!$user->otp || $user->otp !== $request->otp || Carbon::now()->greaterThan($user->otp_expires_at)){
            return response()->json(['message'=>'OTP invalid or expired'], 401);
        }

        // clear otp
        $user->otp = null;
        $user->otp_expires_at = null;
        $user->save();

        // buat token Sanctum
        $token = $user->createToken('mobile-token')->plainTextToken;

        return response()->json([
            'access_token' => $token,
            'token_type' => 'Bearer',
            'user' => $user
        ]);
    }

    public function logout(Request $request)
    {
        // ensure we have a current access token and delete it via the tokens() relation
        $currentToken = $request->user()->currentAccessToken();
        if ($currentToken) {
            $request->user()->tokens()->where('id', $currentToken->id)->delete();
        }

        return response()->json(['message'=>'Logged out']);
    }
}
