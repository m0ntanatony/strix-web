"use client";

import { memo } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { rehypeCodeMeta, mdComponents } from "@/components/vulnerability/MdCodeBlock";

interface MarkdownProps {
  text: string;
  className?: string;
}

// strix web: memoized, so a poll that changes nothing does not re-parse markdown.
export default memo(Markdown);

function Markdown({ text, className = "" }: MarkdownProps) {
  return (
    <div className={`prose-markdown ${className}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        rehypePlugins={[rehypeCodeMeta]}
        components={mdComponents}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
