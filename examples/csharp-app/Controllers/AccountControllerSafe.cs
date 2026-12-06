using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace ExampleApp.Controllers
{
    public class AccountControllerSafe
    {
        // 1. Safe Parameterized FromSqlInterpolated
        public object FindUserSafe(AppDbContext db, string username)
        {
            return db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {username}");
        }


        // 2. Safe System.Text.Json Deserialization
        public object DeserializeSessionSafe(Stream stream)
        {
            return JsonSerializer.Deserialize<object>(stream);
        }


        // 3. Strong SHA-256 Digest
        public byte[] HashInputSafe(string value)
        {
            return SHA256.HashData(Encoding.UTF8.GetBytes(value));
        }


        // 4. Environment Variable Lookup
        public string GetConnectionPasswordSafe()
        {
            return Environment.GetEnvironmentVariable("DB_PASSWORD");
        }
    }
}
