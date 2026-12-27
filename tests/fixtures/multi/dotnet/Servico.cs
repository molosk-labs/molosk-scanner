using System;

namespace Exemplo
{
    public class Servico
    {
        public int Dobro(int valor)
        {
            try
            {
                return valor * 2;
            }
            catch (Exception) {
                return 0;
            }
        }
    }
}
