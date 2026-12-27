using System;

namespace Sample
{
    public class Service
    {
        public int Double(int value)
        {
            try
            {
                return value * 2;
            }
            catch (Exception) {
                return 0;
            }
        }
    }
}
