<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderControllerSafe extends Controller
{
    public function index(Request $request)
    {
        $perPage = min(max(1, (int) $request->input('per_page', 20)), 100);
        $orders = Order::query()->paginate($perPage);
        return response()->json($orders);
    }
}
