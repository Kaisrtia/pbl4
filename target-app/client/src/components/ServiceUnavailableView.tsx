export function ServiceUnavailableView() {
  return (
    <div className="min-h-screen bg-white text-black p-4 font-serif leading-normal">
      <h1 className="text-[2em] font-bold my-4">Service Unavailable</h1>
      <p className="my-4">
        The server is temporarily unable to service your request due to maintenance downtime or
        capacity problems. Please try again later.
      </p>
      <hr className="border-0 border-t border-neutral-500 my-4" />
      <address className="italic text-[0.95em]">HTTP/1.1 503 Service Unavailable</address>
    </div>
  );
}
