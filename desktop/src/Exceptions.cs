using System;

namespace CommaAnswer
{
    internal sealed class AnswerException : Exception
    {
        public AnswerException(string message) : base(message)
        {
        }
    }

    internal sealed class CaptureException : Exception
    {
        public CaptureException(string message) : base(message)
        {
        }
    }
}
