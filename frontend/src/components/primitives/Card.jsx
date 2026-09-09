export function Card({ children, className = "", as: Component = "div", ...rest }) {
  return (
    <Component
      className={`rounded-lg border border-border bg-surface-raised shadow-panel ${className}`}
      {...rest}
    >
      {children}
    </Component>
  );
}

export function CardBody({ children, className = "" }) {
  return <div className={`p-5 ${className}`}>{children}</div>;
}
