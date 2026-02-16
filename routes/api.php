<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuthController;

Route::post('auth/register', [AuthController::class,'register']);
Route::post('auth/login', [AuthController::class,'login']);
Route::post('auth/verify-otp', [AuthController::class,'verifyOtp']);

Route::middleware('auth:sanctum')->group(function(){
    Route::post('auth/logout', [AuthController::class,'logout']);
});
