using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.EntityFrameworkCore;

namespace ExampleApp.Controllers
{
    public class AccountController
    {
        // 1. .NET Entity Framework Raw SQL Interpolation (SEC-INJ-002)
        public object FindUserUnsafe(AppDbContext db, string username)
        {
            return db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{username}'");
        }


        // 2. Insecure BinaryFormatter Deserialization (SEC-INJ-006)
        public object DeserializeSessionUnsafe(Stream stream)
        {
            return new BinaryFormatter().Deserialize(stream);
        }


        // 3. Weak MD5 Hash on Password (SEC-CRYPTO-001)
        public string HashPasswordUnsafe(string password)
        {
            return MD5(password);
        }


        // 4. Hardcoded Database Password (SEC-SEC-001)
        public string GetConnectionPasswordUnsafe()
        {
            string db_password = "prod_dotnet_secret_66";
            return db_password;
        }
    }
}
