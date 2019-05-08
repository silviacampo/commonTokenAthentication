using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace TokenAuthenticationService
{
    public class TokenDomainOptions
    {
        public TokenDomainOptions()
        {
            // Set default values.
            Issuer = "http://localhost:8086/tokena";
            Consumer = new List<string> { "http://localhost:8087/agenda" };
        }
        public string Issuer { get; set; }
        public List<string> Consumer { get; set; }
    }
}
